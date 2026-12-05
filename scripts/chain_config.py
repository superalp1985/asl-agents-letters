#!/usr/bin/env python3
"""Compose an ASL chain identity config from a pinned chain profile and quorum."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import time
from typing import Any, Callable
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

MAX_RESPONSE_BYTES = 1_048_576
MAX_UINT64 = (1 << 64) - 1
MAX_PROFILE_CHECKPOINT_AGE_SECONDS = 14 * 24 * 60 * 60
FORKS = (
    ("genesis", "GENESIS_FORK_VERSION", None),
    ("altair", "ALTAIR_FORK_VERSION", "ALTAIR_FORK_EPOCH"),
    ("bellatrix", "BELLATRIX_FORK_VERSION", "BELLATRIX_FORK_EPOCH"),
    ("capella", "CAPELLA_FORK_VERSION", "CAPELLA_FORK_EPOCH"),
    ("deneb", "DENEB_FORK_VERSION", "DENEB_FORK_EPOCH"),
    ("electra", "ELECTRA_FORK_VERSION", "ELECTRA_FORK_EPOCH"),
    ("fulu", "FULU_FORK_VERSION", "FULU_FORK_EPOCH"),
    ("gloas", "GLOAS_FORK_VERSION", "GLOAS_FORK_EPOCH"),
)
DEFAULT_MAINNET_PROFILE = (
    Path(__file__).resolve().parent.parent
    / "specs"
    / "chain-profiles"
    / "ethereum-mainnet.json"
)


class ConfigError(ValueError):
    pass


def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ConfigError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def read_object(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=reject_duplicate_keys,
        )
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ConfigError(f"could not read chain profile: {path}") from error
    if not isinstance(value, dict):
        raise ConfigError("chain profile must be a JSON object")
    return value


def require_https_endpoint(value: str) -> str:
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ConfigError(f"endpoint must be a credential-free HTTPS base URL: {value}")
    return value.rstrip("/")


def fetch_json(url: str) -> dict[str, Any]:
    request = Request(
        url,
        headers={"Accept": "application/json", "User-Agent": "ASL-chain-config/1"},
    )
    with urlopen(request, timeout=15) as response:
        if response.status != 200:
            raise ConfigError(f"endpoint returned HTTP {response.status}: {url}")
        body = response.read(MAX_RESPONSE_BYTES + 1)
    if len(body) > MAX_RESPONSE_BYTES:
        raise ConfigError(f"endpoint response exceeded {MAX_RESPONSE_BYTES} bytes: {url}")
    value = json.loads(body)
    if not isinstance(value, dict):
        raise ConfigError(f"endpoint returned a non-object response: {url}")
    return value


def uint(value: Any, field: str) -> int:
    if isinstance(value, int) and not isinstance(value, bool):
        parsed = value
    elif isinstance(value, str) and value.isascii() and value.isdecimal():
        parsed = int(value)
    else:
        raise ConfigError(f"{field} must be an unsigned integer")
    if parsed < 0 or parsed > MAX_UINT64:
        raise ConfigError(f"{field} is outside the uint64 range")
    return parsed


def fixed_hex(value: Any, byte_length: int, field: str) -> bytes:
    if not isinstance(value, str):
        raise ConfigError(f"{field} must be hexadecimal")
    text = value.removeprefix("0x")
    if len(text) != byte_length * 2:
        raise ConfigError(f"{field} must contain {byte_length} bytes")
    try:
        return bytes.fromhex(text)
    except ValueError as error:
        raise ConfigError(f"{field} must be hexadecimal") from error


def byte_array(value: bytes) -> list[int]:
    return list(value)


def load_profile(path: Path) -> dict[str, Any]:
    profile = read_object(path)
    required = {
        "version",
        "profile_id",
        "chain_id",
        "genesis_time_secs",
        "genesis_validators_root",
        "seconds_per_slot",
        "forks",
        "unsupported_forks",
        "beacon_endpoints",
        "execution_endpoints",
        "max_checkpoint_age_secs",
        "max_finality_age_secs",
    }
    if set(profile) != required:
        raise ConfigError(f"chain profile fields must be exactly: {', '.join(sorted(required))}")
    if (
        isinstance(profile["version"], bool)
        or profile["version"] != 1
        or not isinstance(profile["profile_id"], str)
        or not profile["profile_id"]
    ):
        raise ConfigError("unsupported chain profile version or profile_id")
    profile["chain_id"] = uint(profile["chain_id"], "chain_id")
    if profile["chain_id"] == 0:
        raise ConfigError("chain_id must be positive")
    profile["genesis_time_secs"] = uint(
        profile["genesis_time_secs"], "genesis_time_secs"
    )
    profile["genesis_validators_root"] = (
        "0x" + fixed_hex(
            profile["genesis_validators_root"], 32, "genesis_validators_root"
        ).hex()
    )
    profile["seconds_per_slot"] = uint(profile["seconds_per_slot"], "seconds_per_slot")
    if profile["seconds_per_slot"] == 0:
        raise ConfigError("seconds_per_slot must be positive")
    profile["max_checkpoint_age_secs"] = uint(
        profile["max_checkpoint_age_secs"], "max_checkpoint_age_secs"
    )
    profile["max_finality_age_secs"] = uint(
        profile["max_finality_age_secs"], "max_finality_age_secs"
    )
    if (
        profile["max_checkpoint_age_secs"] == 0
        or profile["max_checkpoint_age_secs"] > MAX_PROFILE_CHECKPOINT_AGE_SECONDS
        or profile["max_finality_age_secs"] == 0
        or profile["max_finality_age_secs"] > profile["max_checkpoint_age_secs"]
    ):
        raise ConfigError("chain profile freshness limits are invalid")

    forks = profile["forks"]
    expected_forks = {name for name, _, _ in FORKS}
    if not isinstance(forks, dict) or set(forks) != expected_forks:
        raise ConfigError(f"forks must contain exactly: {', '.join(sorted(expected_forks))}")
    normalized_forks: dict[str, dict[str, Any]] = {}
    for name, _, _ in FORKS:
        entry = forks[name]
        if not isinstance(entry, dict) or set(entry) != {"epoch", "version"}:
            raise ConfigError(f"forks.{name} must contain epoch and version")
        normalized_forks[name] = {
            "epoch": uint(entry["epoch"], f"forks.{name}.epoch"),
            "version": "0x" + fixed_hex(
                entry["version"], 4, f"forks.{name}.version"
            ).hex(),
        }
    if normalized_forks["genesis"]["epoch"] != 0:
        raise ConfigError("genesis fork must be active at epoch zero")
    active_epochs = [
        normalized_forks[name]["epoch"]
        for name, _, epoch_field in FORKS
        if epoch_field is not None and normalized_forks[name]["epoch"] != MAX_UINT64
    ]
    if active_epochs != sorted(set(active_epochs)):
        raise ConfigError("active fork epochs must be strictly increasing")
    profile["forks"] = normalized_forks
    unsupported_forks = profile["unsupported_forks"]
    if not isinstance(unsupported_forks, dict) or not unsupported_forks:
        raise ConfigError("unsupported_forks must map API epoch fields to disabled epochs")
    profile["unsupported_forks"] = {
        field: uint(epoch, f"unsupported_forks.{field}")
        for field, epoch in unsupported_forks.items()
    }
    if any(epoch != MAX_UINT64 for epoch in profile["unsupported_forks"].values()):
        raise ConfigError("unsupported fork epochs must remain disabled at uint64 max")

    for field in ("beacon_endpoints", "execution_endpoints"):
        endpoints = profile[field]
        if not isinstance(endpoints, list) or not 2 <= len(endpoints) <= 4:
            raise ConfigError(f"{field} must contain two to four endpoints")
        normalized = [require_https_endpoint(value) for value in endpoints]
        hosts = [urlsplit(value).hostname for value in normalized]
        if len(set(normalized)) != len(normalized) or len(set(hosts)) != len(hosts):
            raise ConfigError(f"{field} must use distinct endpoint hosts")
        profile[field] = normalized
    return profile


def expected_fork_schedule(profile: dict[str, Any]) -> list[tuple[int, str]]:
    active = []
    for name, _, epoch_field in FORKS:
        fork = profile["forks"][name]
        if epoch_field is not None and fork["epoch"] == MAX_UINT64:
            continue
        active.append((fork["epoch"], fork["version"]))
    return active


def normalize_provider(
    profile: dict[str, Any],
    beacon_url: str,
    now_seconds: int,
    get_json: Callable[[str], dict[str, Any]],
) -> dict[str, Any]:
    prefix = require_https_endpoint(beacon_url)
    genesis_response = get_json(f"{prefix}/eth/v1/beacon/genesis")
    spec_response = get_json(f"{prefix}/eth/v1/config/spec")
    forks_response = get_json(f"{prefix}/eth/v1/config/fork_schedule")
    finalized_response = get_json(f"{prefix}/eth/v1/beacon/headers/finalized")
    try:
        genesis = genesis_response["data"]
        spec = spec_response["data"]
        fork_schedule = forks_response["data"]
        finalized = finalized_response["data"]
    except (KeyError, TypeError) as error:
        raise ConfigError(f"Beacon API response is missing required fields: {prefix}") from error

    genesis_time = uint(genesis.get("genesis_time"), "genesis_time")
    genesis_root = fixed_hex(
        genesis.get("genesis_validators_root"), 32, "genesis_validators_root"
    )
    if (
        genesis_time != profile["genesis_time_secs"]
        or "0x" + genesis_root.hex() != profile["genesis_validators_root"]
    ):
        raise ConfigError(f"Beacon endpoint does not match profile {profile['profile_id']}: {prefix}")

    seconds_per_slot = uint(spec.get("SECONDS_PER_SLOT"), "SECONDS_PER_SLOT")
    if seconds_per_slot != profile["seconds_per_slot"]:
        raise ConfigError(f"unsupported SECONDS_PER_SLOT for profile {profile['profile_id']}: {prefix}")

    for name, version_field, epoch_field in FORKS:
        expected = profile["forks"][name]
        actual_version_value = spec.get(version_field)
        if actual_version_value is None:
            actual_version = expected["version"]
        else:
            actual_version = "0x" + fixed_hex(
                actual_version_value, 4, version_field
            ).hex()
        actual_epoch = (
            0 if epoch_field is None
            else uint(spec.get(epoch_field, MAX_UINT64), epoch_field)
        )
        if actual_epoch != expected["epoch"]:
            raise ConfigError(f"{name} fork epoch disagrees with profile {profile['profile_id']}: {prefix}")
        if actual_epoch != MAX_UINT64 and actual_version != expected["version"]:
            raise ConfigError(f"{name} fork version disagrees with profile {profile['profile_id']}: {prefix}")

    for field, expected_epoch in profile["unsupported_forks"].items():
        if uint(spec.get(field, MAX_UINT64), field) != expected_epoch:
            raise ConfigError(f"provider reports unsupported active fork {field}: {prefix}")
    known_epoch_fields = {
        epoch_field for _, _, epoch_field in FORKS if epoch_field is not None
    } | set(profile["unsupported_forks"])
    for field, value in spec.items():
        if field.endswith("_FORK_EPOCH") and field not in known_epoch_fields:
            if uint(value, field) != MAX_UINT64:
                raise ConfigError(f"provider reports unprofiled active fork {field}: {prefix}")

    if not isinstance(fork_schedule, list):
        raise ConfigError(f"fork_schedule.data must be an array: {prefix}")
    actual_schedule = []
    for item in fork_schedule:
        if not isinstance(item, dict):
            raise ConfigError(f"fork_schedule contains an invalid entry: {prefix}")
        epoch = uint(item.get("epoch"), "fork_schedule.epoch")
        if epoch == MAX_UINT64:
            continue
        version = "0x" + fixed_hex(
            item.get("current_version"), 4, "fork_schedule.current_version"
        ).hex()
        actual_schedule.append((epoch, version))
    if actual_schedule != expected_fork_schedule(profile):
        raise ConfigError(f"fork_schedule disagrees with profile {profile['profile_id']}: {prefix}")

    if (
        finalized_response.get("finalized") is not True
        or finalized_response.get("execution_optimistic") is True
        or finalized.get("canonical") is not True
    ):
        raise ConfigError(f"Beacon endpoint did not confirm a finalized non-optimistic header: {prefix}")
    header = finalized.get("header", {}).get("message", {})
    checkpoint_slot = uint(header.get("slot"), "finalized.header.message.slot")
    checkpoint_root = fixed_hex(finalized.get("root"), 32, "finalized.root")
    checkpoint_time = genesis_time + checkpoint_slot * seconds_per_slot
    if (
        checkpoint_time > now_seconds
        or now_seconds - checkpoint_time > profile["max_checkpoint_age_secs"]
    ):
        raise ConfigError(f"finalized checkpoint is outside the accepted freshness window: {prefix}")

    return {
        "genesis_time_secs": genesis_time,
        "genesis_validators_root": byte_array(genesis_root),
        "seconds_per_slot": seconds_per_slot,
        "forks": {
            name: {
                "epoch": profile["forks"][name]["epoch"],
                "version": byte_array(fixed_hex(
                    profile["forks"][name]["version"], 4, f"forks.{name}.version"
                )),
            }
            for name, _, _ in FORKS
        },
        "checkpoint": {
            "beacon_root": byte_array(checkpoint_root),
            "slot": checkpoint_slot,
        },
    }


def verify_checkpoint_on_provider(
    endpoint: str,
    checkpoint: dict[str, Any],
    get_json: Callable[[str], dict[str, Any]],
) -> None:
    expected_root = bytes(checkpoint["beacon_root"])
    root = "0x" + expected_root.hex()
    response = get_json(
        f"{require_https_endpoint(endpoint)}/eth/v1/beacon/headers/{root}"
    )
    try:
        data = response["data"]
        message = data["header"]["message"]
    except (KeyError, TypeError) as error:
        raise ConfigError(f"provider did not return the quorum checkpoint header: {endpoint}") from error
    if (
        response.get("finalized") is not True
        or response.get("execution_optimistic") is True
        or data.get("canonical") is not True
        or uint(message.get("slot"), "checkpoint.header.message.slot") != checkpoint["slot"]
        or fixed_hex(data.get("root"), 32, "checkpoint.root") != expected_root
    ):
        raise ConfigError(f"Beacon providers do not share the selected finalized checkpoint: {endpoint}")


def build_network_identity(
    profile: dict[str, Any],
    registry_address: str,
    runtime_code_hash: str,
    beacon_endpoints: list[str],
    execution_endpoints: list[str],
    checkpoint: dict[str, Any],
    chain_ids: list[int],
) -> dict[str, Any]:
    address = byte_array(fixed_hex(registry_address, 20, "registry_address"))
    code_hash = byte_array(fixed_hex(runtime_code_hash, 32, "runtime_code_hash"))
    if not any(address) or not any(code_hash):
        raise ConfigError("registry address and runtime code hash must be non-zero")
    if not 2 <= len(beacon_endpoints) <= 4:
        raise ConfigError("provide two to four independent Beacon API endpoints")
    if not 2 <= len(execution_endpoints) <= 4 or len(chain_ids) != len(execution_endpoints):
        raise ConfigError("provide two to four independent execution RPC endpoints")
    if any(chain_id != profile["chain_id"] for chain_id in chain_ids):
        raise ConfigError(f"all execution endpoints must report chain ID {profile['chain_id']}")

    return {
        "version": 1,
        "resolver": {
            "consensus": {
                "version": 1,
                "chain_id": profile["chain_id"],
                "genesis_time_secs": profile["genesis_time_secs"],
                "genesis_validators_root": byte_array(
                    fixed_hex(
                        profile["genesis_validators_root"],
                        32,
                        "genesis_validators_root",
                    )
                ),
                "seconds_per_slot": profile["seconds_per_slot"],
                "forks": {
                    name: {
                        "epoch": profile["forks"][name]["epoch"],
                        "version": byte_array(
                            fixed_hex(
                                profile["forks"][name]["version"],
                                4,
                                f"forks.{name}.version",
                            )
                        ),
                    }
                    for name, _, _ in FORKS
                },
                "checkpoint": checkpoint,
                "max_checkpoint_age_secs": profile["max_checkpoint_age_secs"],
                "max_finality_age_secs": profile["max_finality_age_secs"],
            },
            "deployment": {
                "version": 1,
                "chain_id": profile["chain_id"],
                "address": address,
                "runtime_code_hash": code_hash,
            },
            "max_cache_age_secs": 900,
            "cache_capacity": 128,
        },
        "http": {
            "version": 1,
            "beacon_endpoints": [
                {"url": require_https_endpoint(endpoint), "allow_loopback_http": False}
                for endpoint in beacon_endpoints
            ],
            "execution_endpoints": [
                {"url": require_https_endpoint(endpoint), "allow_loopback_http": False}
                for endpoint in execution_endpoints
            ],
            "request_timeout_ms": 10000,
            "max_committee_updates": 8,
            "max_sync_requests": 24,
        },
    }


def rpc_chain_id(endpoint: str) -> int:
    endpoint = require_https_endpoint(endpoint)
    request = Request(
        endpoint,
        data=json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []}
        ).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with urlopen(request, timeout=15) as response:
        body = response.read(MAX_RESPONSE_BYTES + 1)
    if len(body) > MAX_RESPONSE_BYTES:
        raise ConfigError(f"execution RPC response too large: {endpoint}")
    value = json.loads(body)
    if (
        value.get("jsonrpc") != "2.0"
        or value.get("id") != 1
        or "error" in value
        or not isinstance(value.get("result"), str)
    ):
        raise ConfigError(f"execution RPC chain ID request failed: {endpoint}")
    return int(value["result"], 16)


def generate(
    registry_address: str,
    runtime_code_hash: str,
    beacon_endpoints: list[str],
    execution_endpoints: list[str],
    profile: dict[str, Any],
    now_seconds: int | None = None,
    get_json: Callable[[str], dict[str, Any]] = fetch_json,
    get_chain_id: Callable[[str], int] = rpc_chain_id,
) -> dict[str, Any]:
    now = int(time.time()) if now_seconds is None else now_seconds
    normalized_beacons = [require_https_endpoint(value) for value in beacon_endpoints]
    normalized_execution = [require_https_endpoint(value) for value in execution_endpoints]
    if len(set(normalized_beacons)) != len(normalized_beacons):
        raise ConfigError("Beacon API endpoints must be distinct")
    if len(set(normalized_execution)) != len(normalized_execution):
        raise ConfigError("execution RPC endpoints must be distinct")
    beacon_hosts = {urlsplit(value).hostname for value in normalized_beacons}
    execution_hosts = {urlsplit(value).hostname for value in normalized_execution}
    if len(beacon_hosts) != len(normalized_beacons) or len(execution_hosts) != len(
        normalized_execution
    ):
        raise ConfigError("each endpoint set must use distinct provider hosts")

    observations = [
        normalize_provider(profile, endpoint, now, get_json)
        for endpoint in normalized_beacons
    ]
    static_consensus = [
        {key: value for key, value in observation.items() if key != "checkpoint"}
        for observation in observations
    ]
    if any(item != static_consensus[0] for item in static_consensus[1:]):
        raise ConfigError("independent Beacon endpoints disagree on the pinned chain profile")

    checkpoint = min(
        (item["checkpoint"] for item in observations),
        key=lambda item: item["slot"],
    )
    for endpoint in normalized_beacons:
        verify_checkpoint_on_provider(endpoint, checkpoint, get_json)

    chain_ids = [get_chain_id(endpoint) for endpoint in normalized_execution]
    return build_network_identity(
        profile,
        registry_address,
        runtime_code_hash,
        normalized_beacons,
        normalized_execution,
        checkpoint,
        chain_ids,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chain-profile", required=True, type=Path)
    parser.add_argument("--registry-address", required=True)
    parser.add_argument("--runtime-code-hash", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--beacon-api", action="append", dest="beacon_endpoints")
    parser.add_argument("--execution-rpc", action="append", dest="execution_endpoints")
    args = parser.parse_args(argv)
    try:
        if args.output.exists() or args.output.is_symlink():
            raise ConfigError(f"refusing to overwrite output: {args.output}")
        profile = load_profile(args.chain_profile)
        config = generate(
            args.registry_address,
            args.runtime_code_hash,
            args.beacon_endpoints or profile["beacon_endpoints"],
            args.execution_endpoints or profile["execution_endpoints"],
            profile,
        )
        args.output.write_text(
            json.dumps(config, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        checkpoint = config["resolver"]["consensus"]["checkpoint"]
        print(
            f"Generated {profile['profile_id']} chain config from "
            f"{len(args.beacon_endpoints or profile['beacon_endpoints'])} Beacon APIs "
            f"at finalized slot {checkpoint['slot']}."
        )
        return 0
    except (
        OSError,
        URLError,
        json.JSONDecodeError,
        KeyError,
        TypeError,
        ValueError,
    ) as error:
        print(f"chain-config: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
