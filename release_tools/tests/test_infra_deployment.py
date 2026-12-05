from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "infra_deployment.py"
SPEC = importlib.util.spec_from_file_location("infra_deployment", SCRIPT)
assert SPEC and SPEC.loader
infra_deployment = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(infra_deployment)


def manifest() -> dict:
    return {
        "version": 1,
        "network_id": "asl-sepolia-v1",
        "nodes": [
            {
                "operator_id": "operator-one",
                "ssh_host": "203.0.113.10",
                "ssh_user": "ubuntu",
                "ssh_port": 22,
                "ssh_host_key_sha256": "SHA256:" + "A" * 43,
                "external_ip": "8.8.8.8",
                "tcp_port": 4001,
                "quic_port": 4001,
                "byte_quota": 10_737_418_240,
                "ttl_seconds": 604_800,
            },
            {
                "operator_id": "operator-two",
                "ssh_host": "203.0.113.11",
                "ssh_user": "ubuntu",
                "ssh_port": 22,
                "ssh_host_key_sha256": "SHA256:" + "B" * 43,
                "external_ip": "1.1.1.1",
                "tcp_port": 4001,
                "quic_port": 4001,
                "byte_quota": 10_737_418_240,
                "ttl_seconds": 604_800,
            },
        ],
    }


class InfraDeploymentTests(unittest.TestCase):
    def test_manifest_generates_real_listener_addresses_and_blob_storage(self) -> None:
        normalized = infra_deployment.normalize_manifest(manifest())
        config = infra_deployment.render_infra_config(normalized["nodes"][0])
        self.assertIn('"/ip4/8.8.8.8/tcp/4001"', config)
        self.assertIn('"/ip4/8.8.8.8/udp/4001/quic-v1"', config)
        self.assertIn("[blob_store]", config)
        self.assertIn("ttl_seconds = 604800", config)

    def test_peer_ids_are_bound_to_each_public_multiaddr(self) -> None:
        normalized = infra_deployment.normalize_manifest(manifest())
        peer_ids = [
            "12D3KooWFRRvKk3BbR7hAsFRPDG8wZQemwpDMxQJcxDJoHxD5wPV",
            "12D3KooWGWdkvk21zsEjQdCCe9FsM4Vr7EtG9U6Fuha5MkNfDa9e",
        ]
        result = infra_deployment.build_seed_nodes(normalized, peer_ids)
        for node, peer_id in zip(result["nodes"], peer_ids, strict=True):
            self.assertEqual(node["peer_id"], peer_id)
            self.assertTrue(all(address.endswith(f"/p2p/{peer_id}") for address in node["multiaddrs"]))
            self.assertEqual(node["roles"], ["bootstrap", "relay", "storage"])

    def test_plan_can_resume_and_make_seed_nodes_from_persisted_peer_ids(self) -> None:
        source = manifest()
        peer_ids = [
            "12D3KooWFRRvKk3BbR7hAsFRPDG8wZQemwpDMxQJcxDJoHxD5wPV",
            "12D3KooWGWdkvk21zsEjQdCCe9FsM4Vr7EtG9U6Fuha5MkNfDa9e",
        ]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest_path = root / "manifest.json"
            manifest_path.write_text(json.dumps(source), encoding="utf-8")
            plan = infra_deployment.create_plan(
                manifest_path,
                root / "plan",
            )
            resumed = infra_deployment.normalize_plan(
                json.loads((root / "plan" / "deployment-plan.json").read_text())
            )

        self.assertEqual(plan["network_id"], resumed["network_id"])
        self.assertEqual(
            infra_deployment.build_seed_nodes(resumed, peer_ids)["nodes"][1]["peer_id"],
            peer_ids[1],
        )

    def test_manifest_rejects_private_or_duplicate_operator_nodes(self) -> None:
        invalid_ip = manifest()
        invalid_ip["nodes"][0]["external_ip"] = "10.0.0.10"
        with self.assertRaisesRegex(infra_deployment.DeploymentError, "globally routable"):
            infra_deployment.normalize_manifest(invalid_ip)

        duplicate = manifest()
        duplicate["nodes"][1]["operator_id"] = duplicate["nodes"][0]["operator_id"]
        with self.assertRaisesRegex(infra_deployment.DeploymentError, "distinct operator_id"):
            infra_deployment.normalize_manifest(duplicate)

    def test_manifest_requires_distinct_pinned_ssh_host_keys(self) -> None:
        duplicate = manifest()
        duplicate["nodes"][1]["ssh_host_key_sha256"] = duplicate["nodes"][0][
            "ssh_host_key_sha256"
        ]
        with self.assertRaisesRegex(infra_deployment.DeploymentError, "must not share"):
            infra_deployment.normalize_manifest(duplicate)

        malformed = manifest()
        malformed["nodes"][0]["ssh_host_key_sha256"] = "not-a-fingerprint"
        with self.assertRaisesRegex(infra_deployment.DeploymentError, "SSH SHA256 fingerprint"):
            infra_deployment.normalize_manifest(malformed)


if __name__ == "__main__":
    unittest.main()
