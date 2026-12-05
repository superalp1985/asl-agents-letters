from __future__ import annotations

from io import BytesIO
import importlib.util
import json
from pathlib import Path
import tarfile
import unittest


SCRIPT = (
    Path(__file__).resolve().parents[2]
    / "packaging"
    / "linux"
    / "client"
    / "release_archive.py"
)
SPEC = importlib.util.spec_from_file_location("asl_client_release_archive", SCRIPT)
assert SPEC and SPEC.loader
release_archive = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release_archive)


class LinuxClientIdentityAssetsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.network_identity = {
            "version": 1,
            "resolver": {
                "deployment": {"version": 1, "chain_id": 7},
                "consensus": {"version": 1, "chain_id": 7},
            },
            "http": {"version": 1},
        }
        self.onboarding = {
            "version": 1,
            "submission": {"mode": "sponsor"},
        }

    def verify(self) -> None:
        output = BytesIO()
        builder = tarfile.open(fileobj=output, mode="w")
        for name, value in (
            ("payload/bin/assets/network-identity-v1.json", self.network_identity),
            ("payload/bin/assets/identity-onboarding-v1.json", self.onboarding),
        ):
            data = json.dumps(value).encode()
            member = tarfile.TarInfo(name)
            member.size = len(data)
            builder.addfile(member, BytesIO(data))
        builder.close()
        with tarfile.open(fileobj=BytesIO(output.getvalue()), mode="r:") as archive:
            members = {member.name: member for member in archive.getmembers()}
            release_archive.verify_identity_assets(archive, members)

    def test_valid_chain_identity_and_submission_configs_are_accepted(self) -> None:
        self.verify()

    def test_chain_id_mismatch_between_consensus_and_registry_is_rejected(self) -> None:
        self.network_identity["resolver"]["consensus"]["chain_id"] = 8
        with self.assertRaisesRegex(release_archive.ArchiveError, "inconsistent"):
            self.verify()

    def test_unrecognized_submission_mode_is_rejected(self) -> None:
        self.onboarding["submission"]["mode"] = "automatic"
        with self.assertRaisesRegex(release_archive.ArchiveError, "inconsistent"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
