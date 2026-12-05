#!/usr/bin/env python3
"""Prepare and validate a public ASL infra-node deployment plan."""

from __future__ import annotations

import argparse
import ipaddress
import json
from pathlib import Path
import re
import sys
from typing import Any

MAX_NODES = 4
MAX_TTL_SECONDS = 30 * 24 * 60 * 60
SSH_USER_PATTERN = re.compile(r"[a-z_][a-z0-9_-]{0,31}\Z")
SSH_HOST_PATTERN = re.compile(r"[A-Za-z0-9.-]{1,253}\Z")
SSH_KEY_FINGERPRINT_PATTERN = re.compile(r"SHA256:[A-Za-z0-9+/]{43}\Z")
PEER_ID_PATTERN = re.compile(r"12D3KooW[1-9A-HJ-NP-Za-km-z]{32,60}\Z")


class DeploymentError(ValueError):
    pass


def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DeploymentError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def read_json(path: Path) -> Any:
    try:
        return json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=reject_duplicate_keys,
        )
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise DeploymentError(f"could not read JSON input: {path}") from error


def require_uint(value: Any, field: str, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= maximum:
        raise DeploymentError(f"{field} must be an integer between 1 and {maximum}")
    return value


def normalize_manifest(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {"version", "network_id", "nodes"}:
        raise DeploymentError("manifest must contain exactly version, network_id and nodes")
    if isinstance(value["version"], bool) or value["version"] != 1:
        raise DeploymentError("unsupported infra deployment manifest version")
    network_id = value["network_id"]
    if (
        not isinstance(network_id, str)
        or not network_id
        or len(network_id.encode("utf-8")) > 128
        or any(ord(character) < 0x20 for character in network_id)
    ):
        raise DeploymentError("network_id must be a non-empty string of at most 128 UTF-8 bytes")
    nodes = value["nodes"]
    if not isinstance(nodes, list) or not 2 <= len(nodes) <= MAX_NODES:
        raise DeploymentError(f"nodes must contain between 2 and {MAX_NODES} entries")

    normalized: list[dict[str, Any]] = []
    operator_ids: set[str] = set()
    ssh_targets: set[tuple[str, int]] = set()
    ssh_fingerprints: set[str] = set()
    external_addresses: set[tuple[str, int, int]] = set()
    required = {
        "operator_id",
        "ssh_host",
        "ssh_user",
        "ssh_port",
        "ssh_host_key_sha256",
        "external_ip",
        "tcp_port",
        "quic_port",
        "byte_quota",
        "ttl_seconds",
    }
    for index, raw in enumerate(nodes):
        if not isinstance(raw, dict) or set(raw) != required:
            raise DeploymentError(f"nodes[{index}] has an invalid field set")
        operator_id = raw["operator_id"]
        if (
            not isinstance(operator_id, str)
            or not operator_id
            or len(operator_id.encode("utf-8")) > 128
            or any(ord(character) < 0x20 for character in operator_id)
        ):
            raise DeploymentError(f"nodes[{index}].operator_id is invalid")
        if operator_id in operator_ids:
            raise DeploymentError("nodes must use distinct operator_id values")
        operator_ids.add(operator_id)

        ssh_host = raw["ssh_host"]
        if not isinstance(ssh_host, str) or not ssh_host:
            raise DeploymentError(f"nodes[{index}].ssh_host is invalid")
        try:
            ssh_address = ipaddress.ip_address(ssh_host)
            ssh_host = ssh_address.compressed
        except ValueError:
            if not SSH_HOST_PATTERN.fullmatch(ssh_host):
                raise DeploymentError(f"nodes[{index}].ssh_host must be a hostname or IP address")
            ssh_host = ssh_host.lower()
        ssh_user = raw["ssh_user"]
        if not isinstance(ssh_user, str) or not SSH_USER_PATTERN.fullmatch(ssh_user):
            raise DeploymentError(f"nodes[{index}].ssh_user is not a portable Linux account")

        external_ip = raw["external_ip"]
        try:
            public_ip = ipaddress.ip_address(external_ip)
        except (TypeError, ValueError) as error:
            raise DeploymentError(f"nodes[{index}].external_ip must be a public IP address") from error
        if not public_ip.is_global:
            raise DeploymentError(f"nodes[{index}].external_ip is not globally routable")

        ssh_port = require_uint(raw["ssh_port"], f"nodes[{index}].ssh_port", 65535)
        ssh_fingerprint = raw["ssh_host_key_sha256"]
        if (
            not isinstance(ssh_fingerprint, str)
            or not SSH_KEY_FINGERPRINT_PATTERN.fullmatch(ssh_fingerprint)
        ):
            raise DeploymentError(
                f"nodes[{index}].ssh_host_key_sha256 must be an SSH SHA256 fingerprint"
            )
        if ssh_fingerprint in ssh_fingerprints:
            raise DeploymentError("infra nodes must not share an SSH host key fingerprint")
        ssh_fingerprints.add(ssh_fingerprint)
        tcp_port = require_uint(raw["tcp_port"], f"nodes[{index}].tcp_port", 65535)
        quic_port = require_uint(raw["quic_port"], f"nodes[{index}].quic_port", 65535)
        byte_quota = require_uint(raw["byte_quota"], f"nodes[{index}].byte_quota", 2**64 - 1)
        ttl_seconds = require_uint(raw["ttl_seconds"], f"nodes[{index}].ttl_seconds", MAX_TTL_SECONDS)
        if (ssh_host, ssh_port) in ssh_targets:
            raise DeploymentError("each operator must use a distinct SSH target")
        ssh_targets.add((ssh_host, ssh_port))
        address_key = (public_ip.compressed, tcp_port, quic_port)
        if address_key in external_addresses:
            raise DeploymentError("infra nodes must have distinct public listen addresses")
        external_addresses.add(address_key)
        normalized.append(
            {
                "operator_id": operator_id,
                "ssh_host": ssh_host,
                "ssh_user": ssh_user,
                "ssh_port": ssh_port,
                "ssh_host_key_sha256": ssh_fingerprint,
                "external_ip": public_ip.compressed,
                "ip_version": public_ip.version,
                "tcp_port": tcp_port,
                "quic_port": quic_port,
                "byte_quota": byte_quota,
                "ttl_seconds": ttl_seconds,
            }
        )
    return {"version": 1, "network_id": network_id, "nodes": normalized}


def render_infra_config(node: dict[str, Any]) -> str:
    family = f"ip{node['ip_version']}"
    wildcard = "0.0.0.0" if node["ip_version"] == 4 else "::"
    address = node["external_ip"]
    return "\n".join(
        (
            "schema_version = 1",
            'mode = "relay-only"',
            'data_root = "/var/lib/asl-infra"',
            'identity_file = "identity.key"',
            "listen = [",
            f'  "/{family}/{wildcard}/tcp/{node["tcp_port"]}",',
            f'  "/{family}/{wildcard}/udp/{node["quic_port"]}/quic-v1"',
            "]",
            "external_addresses = [",
            f'  "/{family}/{address}/tcp/{node["tcp_port"]}",',
            f'  "/{family}/{address}/udp/{node["quic_port"]}/quic-v1"',
            "]",
            "",
            "[relay]",
            "enabled = true",
            "max_reservations = 128",
            "max_reservations_per_peer = 4",
            "reservation_duration_seconds = 3600",
            "max_circuits = 64",
            "max_circuits_per_peer = 4",
            "max_circuit_seconds = 300",
            "max_circuit_bytes = 134217728",
            "",
            "[blob_store]",
            f'byte_quota = {node["byte_quota"]}',
            f'ttl_seconds = {node["ttl_seconds"]}',
            "",
        )
    )


def build_seed_nodes(plan: dict[str, Any], peer_ids: list[str]) -> dict[str, Any]:
    nodes = plan["nodes"]
    if len(peer_ids) != len(nodes):
        raise DeploymentError("one running PeerId is required for each infra node")
    seed_nodes = []
    for node, peer_id in zip(nodes, peer_ids, strict=True):
        if not isinstance(peer_id, str) or not PEER_ID_PATTERN.fullmatch(peer_id):
            raise DeploymentError("infra node returned an invalid PeerId")
        family = f"ip{node['ip_version']}"
        base_tcp = f"/{family}/{node['external_ip']}/tcp/{node['tcp_port']}"
        base_quic = (
            f"/{family}/{node['external_ip']}/udp/{node['quic_port']}/quic-v1"
        )
        seed_nodes.append(
            {
                "operator_id": node["operator_id"],
                "peer_id": peer_id,
                "multiaddrs": [
                    f"{base_tcp}/p2p/{peer_id}",
                    f"{base_quic}/p2p/{peer_id}",
                ],
                "roles": ["bootstrap", "relay", "storage"],
            }
        )
    return {"nodes": seed_nodes}


def normalize_plan(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {"version", "network_id", "nodes"}:
        raise DeploymentError("deployment plan must contain version, network_id and nodes")
    nodes = value["nodes"]
    if not isinstance(nodes, list):
        raise DeploymentError("deployment plan nodes must be an array")
    manifest_nodes = []
    fields = (
        "operator_id",
        "ssh_host",
        "ssh_user",
        "ssh_port",
        "ssh_host_key_sha256",
        "external_ip",
        "tcp_port",
        "quic_port",
        "byte_quota",
        "ttl_seconds",
    )
    for index, node in enumerate(nodes):
        if not isinstance(node, dict) or any(field not in node for field in fields):
            raise DeploymentError(f"deployment plan node {index} is incomplete")
        manifest_nodes.append({field: node[field] for field in fields})
    return normalize_manifest(
        {
            "version": value["version"],
            "network_id": value["network_id"],
            "nodes": manifest_nodes,
        }
    )


def create_plan(manifest_path: Path, output_directory: Path) -> dict[str, Any]:
    output = output_directory.resolve()
    if output.exists():
        raise DeploymentError(f"refusing to overwrite deployment staging directory: {output}")
    plan = normalize_manifest(read_json(manifest_path))
    output.mkdir(parents=True)
    try:
        for index, node in enumerate(plan["nodes"], start=1):
            filename = f"infra-node-{index:02d}.toml"
            (output / filename).write_text(
                render_infra_config(node),
                encoding="utf-8",
                newline="\n",
            )
        plan_file = output / "deployment-plan.json"
        plan_file.write_text(
            json.dumps(plan, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )
    except OSError:
        for child in output.iterdir():
            if child.is_file():
                child.unlink()
        output.rmdir()
        raise
    return plan


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    plan_parser = commands.add_parser("plan")
    plan_parser.add_argument("--manifest", required=True, type=Path)
    plan_parser.add_argument("--output-directory", required=True, type=Path)
    seed_parser = commands.add_parser("seed-nodes")
    seed_parser.add_argument("--plan", required=True, type=Path)
    seed_parser.add_argument("--peer-ids", required=True, type=Path)
    seed_parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.command == "plan":
            plan = create_plan(args.manifest, args.output_directory)
            print(json.dumps(plan, separators=(",", ":")))
            return 0
        plan = normalize_plan(read_json(args.plan))
        peer_document = read_json(args.peer_ids)
        if not isinstance(peer_document, dict) or set(peer_document) != {"peer_ids"}:
            raise DeploymentError("PeerId report must contain exactly peer_ids")
        result = build_seed_nodes(plan, peer_document["peer_ids"])
        output = args.output.resolve()
        if output.exists() or output.is_symlink():
            raise DeploymentError(f"refusing to overwrite seed-node output: {output}")
        if not output.parent.is_dir():
            raise DeploymentError("seed-node output parent directory must already exist")
        output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(f"Seed node records: {output}")
        return 0
    except (DeploymentError, OSError, UnicodeError, json.JSONDecodeError, TypeError, ValueError) as error:
        print(f"infra-deployment: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
