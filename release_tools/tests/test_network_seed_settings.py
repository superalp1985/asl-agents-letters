from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest


SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "network-seeds.py"
SPEC = importlib.util.spec_from_file_location("network_seeds", SCRIPT)
assert SPEC and SPEC.loader
network_seeds = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(network_seeds)


class NetworkSeedSettingsTests(unittest.TestCase):
    def test_build_payload_from_deployed_node_records_sets_validity_and_checks_roles(self) -> None:
        self.assertTrue(callable(getattr(network_seeds, "build_payload", None)))
        nodes = [
            {
                "operator_id": f"operator-{index}",
                "peer_id": peer_id,
                "multiaddrs": [f"/ip4/8.8.8.{index}/tcp/4001/p2p/{peer_id}"],
                "roles": ["bootstrap", "relay", "storage"],
            }
            for index, peer_id in enumerate(
                (
                    "12D3KooWFRRvKk3BbR7hAsFRPDG8wZQemwpDMxQJcxDJoHxD5wPV",
                    "12D3KooWGWdkvk21zsEjQdCCe9FsM4Vr7EtG9U6Fuha5MkNfDa9e",
                ),
                start=1,
            )
        ]
        payload = network_seeds.build_payload(
            "asl-sepolia-v1",
            nodes,
            now_ms=1_000_000,
            validity_seconds=86_400,
        )

        self.assertEqual(payload["network_id"], "asl-sepolia-v1")
        self.assertEqual(payload["generated_at_ms"], 1_000_000)
        self.assertEqual(payload["expires_at_ms"], 87_400_000)
        self.assertEqual(len(payload["nodes"]), 2)

        nodes[1]["operator_id"] = nodes[0]["operator_id"]
        with self.assertRaisesRegex(ValueError, "distinct operator_id"):
            network_seeds.build_payload(
                "asl-sepolia-v1",
                nodes,
                now_ms=1_000_000,
                validity_seconds=86_400,
            )

    def test_rendered_settings_enable_hybrid_endpoints_without_granting_authorization(self) -> None:
        key = bytes(range(32))
        settings = network_seeds.network_settings_document("asl-public-v1", key)
        self.assertEqual(settings["address_scope"], "hybrid")
        self.assertTrue(settings["listen_on_interfaces"])
        self.assertEqual(settings["tcp_port"], 4001)
        self.assertEqual(settings["quic_port"], 4002)
        self.assertFalse(settings["auto_connect_authorized"])
        self.assertEqual(settings["disconnected_peers"], [])
        self.assertEqual(settings["network_seed_public_key"], key.hex())
        self.assertEqual(settings["network_seed_network_id"], "asl-public-v1")
        self.assertTrue(settings["loopback_groups"])
        self.assertEqual(settings["bootstrap_multiaddrs"], [])
        self.assertEqual(settings["relay_addresses"], [])
        self.assertEqual(settings["storage_addresses"], [])

    def test_settings_reject_empty_network_ids_and_wrong_key_size(self) -> None:
        with self.assertRaisesRegex(ValueError, "network_id"):
            network_seeds.network_settings_document("", bytes(range(32)))
        with self.assertRaisesRegex(ValueError, "exactly 32 bytes"):
            network_seeds.network_settings_document("asl-public-v1", bytes(31))

    def test_payload_requires_a_relay_role_for_fallback_connectivity(self) -> None:
        payload = {
            "version": 1,
            "network_id": "asl-public-v1",
            "generated_at_ms": 1_000,
            "expires_at_ms": 10_000,
            "nodes": [
                {
                    "operator_id": f"operator-{index}",
                    "peer_id": peer_id,
                    "multiaddrs": [f"/ip4/8.8.8.{index}/tcp/4001/p2p/{peer_id}"],
                    "roles": ["bootstrap", "relay", "storage"],
                }
                for index, peer_id in enumerate(
                    (
                        "12D3KooWFRRvKk3BbR7hAsFRPDG8wZQemwpDMxQJcxDJoHxD5wPV",
                        "12D3KooWGWdkvk21zsEjQdCCe9FsM4Vr7EtG9U6Fuha5MkNfDa9e",
                        )
                )
            ],
        }

        self.assertEqual(
            network_seeds.validate_payload(payload, 2_000)["network_id"],
            "asl-public-v1",
        )
        payload["nodes"][0]["roles"].remove("storage")
        payload["nodes"][1]["roles"].remove("storage")
        with self.assertRaisesRegex(ValueError, "storage"):
            network_seeds.validate_payload(payload, 2_000, require_storage=True)
        payload["nodes"][0]["roles"].append("storage")
        payload["nodes"][1]["roles"].append("storage")
        payload["nodes"][0]["roles"].remove("relay")
        payload["nodes"][1]["roles"].remove("relay")

        with self.assertRaisesRegex(ValueError, "relay"):
            network_seeds.validate_payload(payload, 2_000)


if __name__ == "__main__":
    unittest.main()
