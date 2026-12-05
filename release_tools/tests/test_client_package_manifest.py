from __future__ import annotations

import importlib.util
import hashlib
import json
from pathlib import Path
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "client_package_manifest.py"
SPEC = importlib.util.spec_from_file_location("client_package_manifest", SCRIPT)
assert SPEC and SPEC.loader
client_package_manifest = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(client_package_manifest)


class ClientPackageManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.relative_files = {
            "windows": "client-packages/windows/asl-client.zip",
            "linux_tar": "client-packages/linux/asl-client.tar.gz",
            "linux_deb": "client-packages/linux/asl-client.deb",
            "network_seeds": "infra/network-seeds.json",
            "network_seed_public_key": "infra/network-seeds.public-key.hex",
            "network_settings": "infra/network-settings-v1.json",
            "network_identity": "chain/network-identity-v1.json",
            "identity_onboarding": "chain/identity-onboarding-v1.json",
        }
        self.contents = {
            "windows": b"windows package",
            "linux_tar": b"linux archive",
            "linux_deb": b"linux deb",
            "network_seeds": b"signed seeds",
            "network_seed_public_key": b"pinned seed public key",
            "network_settings": b"first-run network settings",
            "network_identity": b"chain identity",
            "identity_onboarding": b"onboarding policy",
        }
        self.files: dict[str, Path] = {}
        for name, relative in self.relative_files.items():
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(self.contents[name])
            self.files[name] = path
        for name in ("linux_tar", "linux_deb"):
            path = self.files[name]
            digest = client_package_manifest.sha256_file(path)
            Path(f"{path}.sha256").write_text(
                f"{digest}  {path.name}\n",
                encoding="ascii",
            )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def add_release_signatures(self) -> str:
        raw_key = bytes(range(32))
        key_hash = hashlib.sha256(raw_key).hexdigest()
        windows = self.files["windows"]
        windows_stem = windows.stem
        windows_manifest = {
            "format_version": 1,
            "version": "1.0.0",
            "platform": "windows-x86_64",
            "archive_bytes": windows.stat().st_size,
            "sha256": client_package_manifest.sha256_file(windows),
        }
        windows_directory = windows.parent
        (windows_directory / f"{windows_stem}.manifest.json").write_text(
            json.dumps(windows_manifest),
            encoding="utf-8",
        )
        (windows_directory / f"{windows_stem}.manifest.sig").write_bytes(bytes(64))
        (windows_directory / f"{windows_stem}.release-key.ed25519").write_bytes(raw_key)
        (windows_directory / f"{windows_stem}.release-key.pem").write_text(
            "ed25519 public key",
            encoding="ascii",
        )
        (windows_directory / f"{windows_stem}.sha256").write_text(
            f"{client_package_manifest.sha256_file(windows)}  {windows.name}\n",
            encoding="ascii",
        )

        for name in ("linux_tar", "linux_deb"):
            artifact = self.files[name]
            signature_directory = (
                self.root
                / "client-packages"
                / "signatures"
                / ("linux-tar" if name == "linux_tar" else "linux-deb")
            )
            signature_directory.mkdir(parents=True)
            stem = signature_directory / artifact.name
            platform = (
                "linux-x86_64-tar-gz" if name == "linux_tar" else "linux-x86_64-deb"
            )
            release_manifest = {
                "filename": artifact.name,
                "format_version": 1,
                "platform": platform,
                "sha256": client_package_manifest.sha256_file(artifact),
                "size": artifact.stat().st_size,
                "version": "1.0.0",
            }
            Path(f"{stem}.manifest.json").write_text(
                json.dumps(release_manifest, separators=(",", ":"), sort_keys=True) + "\n",
                encoding="ascii",
            )
            Path(f"{stem}.sig").write_bytes(bytes(64))
            Path(f"{stem}.release-key.pem").write_text(
                "ed25519 public key",
                encoding="ascii",
            )
            Path(f"{stem}.release-key.ed25519").write_bytes(raw_key)
            Path(f"{stem}.sha256").write_text(
                f"{client_package_manifest.sha256_file(artifact)}  {artifact.name}\n",
                encoding="ascii",
            )
        return key_hash

    def test_manifest_records_both_installers_and_their_network_assets(self) -> None:
        manifest = client_package_manifest.build_manifest(
            self.root,
            "asl-sepolia-v1",
            self.files,
        )

        self.assertEqual(manifest["network_id"], "asl-sepolia-v1")
        packages = {item["platform"]: item for item in manifest["packages"]}
        self.assertEqual(
            set(packages),
            {"windows-x86_64", "linux-x86_64-tar-gz", "linux-x86_64-deb"},
        )
        self.assertEqual(packages["windows-x86_64"]["path"], self.relative_files["windows"])
        self.assertEqual(
            packages["linux-x86_64-tar-gz"]["sha256"],
            client_package_manifest.sha256_file(self.files["linux_tar"]),
        )
        self.assertIn("sha256_sidecar", packages["linux-x86_64-tar-gz"])
        self.assertEqual(manifest["integrity"], "sha256-integrity-only")
        self.assertEqual(
            manifest["assets"]["network_seeds"]["sha256"],
            client_package_manifest.sha256_file(self.files["network_seeds"]),
        )
        self.assertEqual(
            manifest["assets"]["network_seed_public_key"]["path"],
            self.relative_files["network_seed_public_key"],
        )
        self.assertEqual(
            manifest["assets"]["network_settings"]["path"],
            self.relative_files["network_settings"],
        )
        self.assertEqual(
            manifest["assets"]["identity_onboarding"]["path"],
            self.relative_files["identity_onboarding"],
        )

    def test_manifest_writer_serializes_the_verified_package_inventory(self) -> None:
        manifest = client_package_manifest.build_manifest(
            self.root,
            "asl-sepolia-v1",
            self.files,
        )
        output = self.root / "client-packages.json"

        client_package_manifest.write_manifest(output, manifest)

        self.assertEqual(json.loads(output.read_text(encoding="utf-8")), manifest)
        client_package_manifest.write_manifest(output, manifest)

    def test_manifest_writer_rejects_a_stale_inventory(self) -> None:
        output = self.root / "client-packages.json"
        output.write_text('{"version":0}\n', encoding="utf-8")

        with self.assertRaises(client_package_manifest.ManifestError):
            client_package_manifest.write_manifest(
                output,
                {"version": 1, "network_id": "asl-sepolia-v1"},
            )

    def test_manifest_records_all_three_self_signed_release_receipts(self) -> None:
        key_hash = self.add_release_signatures()

        manifest = client_package_manifest.build_manifest(
            self.root,
            "asl-sepolia-v1",
            self.files,
            key_hash,
        )

        self.assertEqual(manifest["integrity"], "self-signed-ed25519")
        self.assertEqual(manifest["client_release_key_sha256"], key_hash)
        self.assertEqual(
            {entry["platform"] for entry in manifest["release_signatures"]},
            {"windows-x86_64", "linux-x86_64-tar-gz", "linux-x86_64-deb"},
        )

    def test_manifest_rejects_missing_client_or_identity_assets(self) -> None:
        incomplete = dict(self.files)
        incomplete.pop("linux_deb")

        with self.assertRaises(client_package_manifest.ManifestError):
            client_package_manifest.build_manifest(
                self.root,
                "asl-sepolia-v1",
                incomplete,
            )

    def test_manifest_rejects_a_release_signature_from_an_unpinned_key(self) -> None:
        key_hash = self.add_release_signatures()

        with self.assertRaisesRegex(client_package_manifest.ManifestError, "fingerprint"):
            client_package_manifest.build_manifest(
                self.root,
                "asl-sepolia-v1",
                self.files,
                "0" * 64 if key_hash != "0" * 64 else "1" * 64,
            )

    def test_manifest_rejects_a_mismatched_package_sidecar(self) -> None:
        path = self.files["linux_deb"]
        Path(f"{path}.sha256").write_text(f"{'0' * 64}  {path.name}\n", encoding="ascii")

        with self.assertRaisesRegex(client_package_manifest.ManifestError, "does not match"):
            client_package_manifest.build_manifest(
                self.root,
                "asl-sepolia-v1",
                self.files,
            )


if __name__ == "__main__":
    unittest.main()
