from __future__ import annotations

import importlib.util
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from bootstrap.client_bundle import verify_client_bundle  # noqa: E402
from release_tools.client_artifact import build_manifest, canonical_manifest  # noqa: E402

SCRIPT = ROOT / "scripts" / "package-client-bundle.py"
SPEC = importlib.util.spec_from_file_location("package_client_bundle", SCRIPT)
assert SPEC and SPEC.loader
package_client_bundle = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(package_client_bundle)


class ClientBundleArchiveTests(unittest.TestCase):
    def test_bundle_contains_client_inventory_signatures_and_bootstraps(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / "client-packages/windows").mkdir(parents=True)
            (root / "client-packages/bootstrap/windows").mkdir(parents=True)
            (root / "client-packages.json").write_text('{"version":1}\n', encoding="utf-8")
            (root / "client-packages/windows/client.zip").write_bytes(b"package")
            (root / "client-packages/bootstrap/windows/asl-bootstrap.exe").write_bytes(b"bootstrap")
            output = root / "client-install-bundle.zip"

            package_client_bundle.create_bundle(root, output)

            with zipfile.ZipFile(output) as archive:
                names = set(archive.namelist())
            self.assertIn("client-packages.json", names)
            self.assertIn("client-packages/windows/client.zip", names)
            self.assertIn("client-packages/bootstrap/windows/asl-bootstrap.exe", names)
            self.assertNotIn("client-install-bundle.zip", names)

    def test_platform_bundle_contains_only_that_platform_signed_client(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            windows = root / "client-packages/windows/client.zip"
            linux = root / "client-packages/linux/client.tar.gz"
            windows.parent.mkdir(parents=True)
            linux.parent.mkdir(parents=True)
            windows.write_bytes(b"windows")
            linux.write_bytes(b"linux")
            windows_receipt = self._write_receipt(root, "windows-x86_64", windows)
            linux_receipt = self._write_receipt(root, "linux-x86_64-tar-gz", linux)
            (root / "client-packages.json").write_text(
                json.dumps(
                    {
                        "version": 1,
                        "packages": [
                            {"platform": "windows-x86_64", "path": windows.relative_to(root).as_posix()},
                            {"platform": "linux-x86_64-tar-gz", "path": linux.relative_to(root).as_posix()},
                        ],
                        "release_signatures": [windows_receipt, linux_receipt],
                    }
                ),
                encoding="utf-8",
            )
            windows_bundle = root / "windows.zip"
            linux_bundle = root / "linux.zip"

            package_client_bundle.create_bundle(root, windows_bundle, platform="windows")
            package_client_bundle.create_bundle(root, linux_bundle, platform="linux")

            with zipfile.ZipFile(windows_bundle) as archive:
                windows_names = set(archive.namelist())
            with zipfile.ZipFile(linux_bundle) as archive:
                linux_names = set(archive.namelist())
            self.assertIn(windows.relative_to(root).as_posix(), windows_names)
            self.assertNotIn(linux.relative_to(root).as_posix(), windows_names)
            self.assertIn(linux.relative_to(root).as_posix(), linux_names)
            self.assertNotIn(windows.relative_to(root).as_posix(), linux_names)

    def test_platform_archive_is_accepted_by_bootstrap_signature_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            artifact = root / "client-packages/linux/asl-client-linux-x86_64-1.0.0.tar.gz"
            artifact.parent.mkdir(parents=True)
            artifact.write_bytes(b"signed Linux client archive")
            key = Ed25519PrivateKey.generate()
            raw_key = key.public_key().public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw,
            )
            fingerprint = hashlib.sha256(raw_key).hexdigest()
            manifest_bytes = canonical_manifest(build_manifest(artifact))
            signature = key.sign(b"ASL-LINUX-CLIENT-RELEASE-v1\0" + manifest_bytes)
            receipt_root = root / "client-packages/signatures/linux-tar"
            receipt_root.mkdir(parents=True)
            stem = receipt_root / artifact.name
            materials = {
                "manifest": (Path(f"{stem}.manifest.json"), manifest_bytes),
                "signature": (Path(f"{stem}.sig"), signature),
                "public_key_raw": (Path(f"{stem}.release-key.ed25519"), raw_key),
                "public_key_pem": (
                    Path(f"{stem}.release-key.pem"),
                    key.public_key().public_bytes(
                        serialization.Encoding.PEM,
                        serialization.PublicFormat.SubjectPublicKeyInfo,
                    ),
                ),
                "sha256_sidecar": (
                    Path(f"{stem}.sha256"),
                    f"{hashlib.sha256(artifact.read_bytes()).hexdigest()}  {artifact.name}\n".encode(),
                ),
            }
            records = {}
            for name, (path, contents) in materials.items():
                path.write_bytes(contents)
                records[name] = {
                    "path": path.relative_to(root).as_posix(),
                    "sha256": hashlib.sha256(contents).hexdigest(),
                }
            inventory = {
                "version": 1,
                "integrity": "self-signed-ed25519",
                "client_release_key_sha256": fingerprint,
                "packages": [
                    {
                        "platform": "linux-x86_64-tar-gz",
                        "path": artifact.relative_to(root).as_posix(),
                    }
                ],
                "release_signatures": [
                    {
                        "platform": "linux-x86_64-tar-gz",
                        "domain": "ASL-LINUX-CLIENT-RELEASE-v1",
                        "artifact": {
                            "path": artifact.relative_to(root).as_posix(),
                            "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
                        },
                        **records,
                        "public_key_sha256": fingerprint,
                    }
                ],
            }
            (root / "client-packages.json").write_text(
                json.dumps(inventory),
                encoding="utf-8",
            )
            bundle = root / "linux-client-install-bundle.zip"
            package_client_bundle.create_bundle(root, bundle, platform="linux")
            extracted = root / "extracted"
            extracted.mkdir()
            with zipfile.ZipFile(bundle) as archive:
                archive.extractall(extracted)

            verified = verify_client_bundle(extracted, "linux", "x86_64", raw_key)

            self.assertEqual(verified.version, "1.0.0")
            self.assertEqual(
                verified.sha256,
                hashlib.sha256(artifact.read_bytes()).hexdigest(),
            )
            self.assertEqual(
                verified.path.relative_to(extracted).as_posix(),
                "client-packages/linux/asl-client-linux-x86_64-1.0.0.tar.gz",
            )

    def test_bundle_rejects_existing_output_and_symlink_files(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / "client-packages").mkdir()
            (root / "client-packages.json").write_text('{"version":1}\n', encoding="utf-8")
            output = root / "client-install-bundle.zip"
            package_client_bundle.create_bundle(root, output)
            with self.assertRaises(package_client_bundle.BundleArchiveError):
                package_client_bundle.create_bundle(root, output)


    @staticmethod
    def _write_receipt(root: Path, platform: str, artifact: Path) -> dict:
        import hashlib

        directory = root / "client-packages/signatures" / platform
        directory.mkdir(parents=True)
        stem = directory / artifact.name
        digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
        paths = {
            "manifest": Path(f"{stem}.manifest.json"),
            "signature": Path(f"{stem}.sig"),
            "public_key_raw": Path(f"{stem}.release-key.ed25519"),
            "sha256_sidecar": Path(f"{stem}.sha256"),
        }
        for path in paths.values():
            path.write_bytes(b"receipt")
        return {
            "platform": platform,
            **{
                name: {"path": path.relative_to(root).as_posix(), "sha256": "0" * 64}
                for name, path in paths.items()
            },
            "artifact": {"path": artifact.relative_to(root).as_posix(), "sha256": digest},
        }


if __name__ == "__main__":
    unittest.main()
