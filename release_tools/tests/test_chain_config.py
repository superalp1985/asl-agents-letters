from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "chain_config.py"
SPEC = importlib.util.spec_from_file_location("asl_chain_config", SCRIPT)
assert SPEC and SPEC.loader
chain_config = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(chain_config)

MAINNET_PROFILE = ROOT / "specs" / "chain-profiles" / "ethereum-mainnet.json"
SEPOLIA_PROFILE = ROOT / "specs" / "chain-profiles" / "ethereum-sepolia.json"


def beacon_responses(
    profile: dict,
    slot: int,
    root: str,
    known_checkpoints: dict[str, int] | None = None,
) -> dict[str, dict]:
    spec = {"SECONDS_PER_SLOT": str(profile["seconds_per_slot"])}
    schedule = []
    for name, version_field, epoch_field in chain_config.FORKS:
        fork = profile["forks"][name]
        spec[version_field] = fork["version"]
        if epoch_field is not None:
            spec[epoch_field] = str(fork["epoch"])
        if epoch_field is None or fork["epoch"] != chain_config.MAX_UINT64:
            schedule.append(
                {
                    "epoch": str(fork["epoch"]),
                    "current_version": fork["version"],
                }
            )
    spec.update(
        {field: str(epoch) for field, epoch in profile["unsupported_forks"].items()}
    )
    known = known_checkpoints or {root: slot}
    root_responses = {
        checkpoint_root: {
            "finalized": True,
            "execution_optimistic": False,
            "data": {
                "root": checkpoint_root,
                "canonical": True,
                "header": {"message": {"slot": str(checkpoint_slot)}},
            },
        }
        for checkpoint_root, checkpoint_slot in known.items()
    }
    return {
        "paths": {
            "/eth/v1/beacon/genesis": {
                "data": {
                    "genesis_time": str(profile["genesis_time_secs"]),
                    "genesis_validators_root": profile["genesis_validators_root"],
                }
            },
            "/eth/v1/config/spec": {"data": spec},
            "/eth/v1/config/fork_schedule": {"data": schedule},
            "/eth/v1/beacon/headers/finalized": {
                "finalized": True,
                "execution_optimistic": False,
                "data": {
                    "root": root,
                    "canonical": True,
                    "header": {"message": {"slot": str(slot)}},
                },
            },
        },
        "roots": root_responses,
    }


class ChainConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self.profile = chain_config.load_profile(MAINNET_PROFILE)
        self.now = self.profile["genesis_time_secs"] + 1_000_000 * 12 + 10
        self.beacons = [
            "https://beacon-one.example",
            "https://beacon-two.example",
        ]
        self.executions = [
            "https://execution-one.example",
            "https://execution-two.example",
        ]
        root = "0x" + "ab" * 32
        data = beacon_responses(self.profile, 1_000_000, root)
        self.providers = {endpoint: data for endpoint in self.beacons}
        self.chain_ids = {endpoint: self.profile["chain_id"] for endpoint in self.executions}

    def fake_get(self, url: str) -> dict:
        parsed = urlsplit(url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        path = parsed.path
        if path.startswith("/eth/v1/beacon/headers/0x"):
            root = path.rsplit("/", 1)[-1]
            return self.providers[base]["roots"].get(
                root,
                {
                    "finalized": False,
                    "execution_optimistic": False,
                    "data": {
                        "root": root,
                        "canonical": False,
                        "header": {"message": {"slot": "0"}},
                    },
                },
            )
        return self.providers[base]["paths"][path]

    def generate(self, profile: dict | None = None) -> dict:
        selected = profile or self.profile
        return chain_config.generate(
            "0x" + "12" * 20,
            "0x" + "34" * 32,
            self.beacons,
            self.executions,
            selected,
            self.now,
            self.fake_get,
            lambda endpoint: self.chain_ids[endpoint],
        )

    def test_unsigned_chain_values_reject_fractional_json_numbers(self) -> None:
        for value in (1.5, True, "1.5", "+1", " 1", "１"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(chain_config.ConfigError, "unsigned integer"):
                    chain_config.uint(value, "chain_id")
        self.assertEqual(chain_config.uint("1", "chain_id"), 1)

    def test_generator_accepts_an_explicit_chain_profile(self) -> None:
        self.assertIn("profile", chain_config.generate.__code__.co_varnames)

    def test_mainnet_profile_builds_chain_config(self) -> None:
        config = self.generate()
        consensus = config["resolver"]["consensus"]
        self.assertEqual(consensus["chain_id"], 1)
        self.assertEqual(consensus["checkpoint"]["slot"], 1_000_000)
        self.assertEqual(
            consensus["genesis_time_secs"], self.profile["genesis_time_secs"]
        )
        self.assertEqual(config["resolver"]["deployment"]["chain_id"], 1)
        self.assertEqual(len(config["http"]["beacon_endpoints"]), 2)
        self.assertEqual(len(config["http"]["execution_endpoints"]), 2)

    def test_sepolia_profile_builds_testnet_chain_config(self) -> None:
        profile = chain_config.load_profile(SEPOLIA_PROFILE)
        self.now = profile["genesis_time_secs"] + 500_000 * 12 + 10
        root = "0x" + "cd" * 32
        data = beacon_responses(profile, 500_000, root)
        self.providers = {endpoint: data for endpoint in self.beacons}
        self.chain_ids = {
            endpoint: profile["chain_id"] for endpoint in self.executions
        }

        config = self.generate(profile)
        consensus = config["resolver"]["consensus"]
        self.assertEqual(consensus["chain_id"], 11155111)
        self.assertEqual(consensus["checkpoint"]["slot"], 500_000)
        self.assertEqual(consensus["forks"]["gloas"]["epoch"], 353024)
        self.assertEqual(config["resolver"]["deployment"]["chain_id"], 11155111)

    def test_accepts_lagging_beacon_provider_when_checkpoint_is_common_finalized(self) -> None:
        old_root = "0x" + "ab" * 32
        new_root = "0x" + "cd" * 32
        self.now = self.profile["genesis_time_secs"] + 1_000_002 * 12 + 10
        self.providers[self.beacons[0]] = beacon_responses(
            self.profile, 1_000_000, old_root
        )
        self.providers[self.beacons[1]] = beacon_responses(
            self.profile,
            1_000_002,
            new_root,
            {old_root: 1_000_000, new_root: 1_000_002},
        )

        config = self.generate()
        self.assertEqual(
            config["resolver"]["consensus"]["checkpoint"]["slot"], 1_000_000
        )
        self.assertEqual(
            config["resolver"]["consensus"]["checkpoint"]["beacon_root"],
            list(bytes.fromhex(old_root[2:])),
        )

    def test_rejects_provider_that_does_not_finalize_selected_checkpoint(self) -> None:
        old_root = "0x" + "ab" * 32
        new_root = "0x" + "cd" * 32
        self.now = self.profile["genesis_time_secs"] + 1_000_002 * 12 + 10
        self.providers[self.beacons[0]] = beacon_responses(
            self.profile, 1_000_000, old_root
        )
        self.providers[self.beacons[1]] = beacon_responses(
            self.profile, 1_000_002, new_root
        )

        with self.assertRaisesRegex(chain_config.ConfigError, "share the selected"):
            self.generate()

    def test_rejects_stale_checkpoint(self) -> None:
        with self.assertRaisesRegex(chain_config.ConfigError, "freshness"):
            chain_config.generate(
                "0x" + "12" * 20,
                "0x" + "34" * 32,
                self.beacons,
                self.executions,
                self.profile,
                self.now + 15 * 24 * 60 * 60,
                self.fake_get,
                lambda endpoint: self.chain_ids[endpoint],
            )

    def test_rejects_beacon_provider_with_wrong_profile_genesis(self) -> None:
        profile = dict(self.profile)
        profile["genesis_time_secs"] += 1
        with self.assertRaisesRegex(chain_config.ConfigError, "does not match profile"):
            self.generate(profile)

    def test_rejects_provider_fork_schedule_outside_profile(self) -> None:
        self.providers[self.beacons[1]]["paths"]["/eth/v1/config/spec"]["data"][
            "HEZE_FORK_EPOCH"
        ] = "500000"
        with self.assertRaisesRegex(chain_config.ConfigError, "unsupported active fork"):
            self.generate()

    def test_rejects_unprofiled_active_fork_field(self) -> None:
        self.providers[self.beacons[1]]["paths"]["/eth/v1/config/spec"]["data"][
            "FUTURE_FORK_EPOCH"
        ] = "500000"
        with self.assertRaisesRegex(chain_config.ConfigError, "unprofiled active fork"):
            self.generate()

    def test_rejects_execution_rpc_on_another_chain(self) -> None:
        self.chain_ids[self.executions[1]] = 11155111
        with self.assertRaisesRegex(chain_config.ConfigError, "chain ID 1"):
            self.generate()

    def test_profiles_pin_distinct_chain_ids(self) -> None:
        sepolia = chain_config.load_profile(SEPOLIA_PROFILE)
        self.assertEqual(self.profile["chain_id"], 1)
        self.assertEqual(sepolia["chain_id"], 11155111)
        self.assertNotEqual(
            self.profile["genesis_validators_root"],
            sepolia["genesis_validators_root"],
        )


if __name__ == "__main__":
    unittest.main()
