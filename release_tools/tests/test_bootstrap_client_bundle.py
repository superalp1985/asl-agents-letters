from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from bootstrap import asl_bootstrap  # noqa: E402
from bootstrap.client_bundle import BundleError, verify_client_bundle  # noqa: E402


class ClientBundleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.key = Ed25519PrivateKey.generate()
        self.raw_key = self.key.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        self.fingerprint = __import__("hashlib").sha256(self.raw_key).hexdigest()
        self.bundle = self.root / "bundle"
        self.windows = self.bundle / "client-packages/windows/asl-client-windows-x86_64.zip"
        self.linux = self.bundle / "client-packages/linux/asl-client-linux-x86_64-1.0.0.tar.gz"
        self.windows.parent.mkdir(parents=True)
        self.linux.parent.mkdir(parents=True)
        self.windows.write_bytes(b"windows signed payload")
        self.linux.write_bytes(b"linux signed payload")
        self._write_windows_receipt()
        self._write_inventory()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    @staticmethod
    def digest(path: Path) -> str:
        import hashlib

        return hashlib.sha256(path.read_bytes()).hexdigest()

    def _write_windows_receipt(self) -> dict:
        import json

        manifest = {
            "format_version": 1,
            "version": "1.0.0",
            "platform": "windows-x86_64",
            "archive_bytes": self.windows.stat().st_size,
            "sha256": self.digest(self.windows),
        }
        manifest_bytes = json.dumps(manifest, separators=(",", ":")).encode()
        directory = self.windows.parent
        (directory / "asl-client-windows-x86_64.manifest.json").write_bytes(manifest_bytes)
        (directory / "asl-client-windows-x86_64.manifest.sig").write_bytes(
            self.key.sign(b"ASL-WINDOWS-UPDATE-v1\0" + manifest_bytes)
        )
        (directory / "asl-client-windows-x86_64.release-key.ed25519").write_bytes(self.raw_key)
        self._write_pem(directory / "asl-client-windows-x86_64.release-key.pem")
        checksum = directory / "asl-client-windows-x86_64.sha256"
        checksum.write_text(
            f"{self.digest(self.windows)}  {self.windows.name}\n",
            encoding="ascii",
        )
        return {
            "platform": "windows-x86_64",
            "domain": "ASL-WINDOWS-UPDATE-v1",
            "artifact": self.windows.relative_to(self.bundle).as_posix(),
            "manifest": (directory / "asl-client-windows-x86_64.manifest.json")
            .relative_to(self.bundle)
            .as_posix(),
            "signature": (directory / "asl-client-windows-x86_64.manifest.sig")
            .relative_to(self.bundle)
            .as_posix(),
            "public_key_raw": (directory / "asl-client-windows-x86_64.release-key.ed25519")
            .relative_to(self.bundle)
            .as_posix(),
            "public_key_pem": (directory / "asl-client-windows-x86_64.release-key.pem")
            .relative_to(self.bundle)
            .as_posix(),
            "sha256_sidecar": checksum.relative_to(self.bundle).as_posix(),
            "public_key_sha256": self.fingerprint,
        }

    def _write_pem(self, path: Path) -> None:
        path.write_bytes(
            self.key.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )

    def _write_inventory(self) -> None:
        import json

        windows_receipt = {
            "platform": "windows-x86_64",
            "domain": "ASL-WINDOWS-UPDATE-v1",
            "artifact": {
                "path": self.windows.relative_to(self.bundle).as_posix(),
                "sha256": self.digest(self.windows),
            },
            "signature": {
                "path": (
                self.windows.parent / "asl-client-windows-x86_64.manifest.sig"
                ).relative_to(self.bundle).as_posix(),
                "sha256": self.digest(self.windows.parent / "asl-client-windows-x86_64.manifest.sig"),
            },
            "manifest": {
                "path": (
                self.windows.parent / "asl-client-windows-x86_64.manifest.json"
                ).relative_to(self.bundle).as_posix(),
                "sha256": self.digest(self.windows.parent / "asl-client-windows-x86_64.manifest.json"),
            },
            "public_key_raw": {
                "path": (
                self.windows.parent / "asl-client-windows-x86_64.release-key.ed25519"
                ).relative_to(self.bundle).as_posix(),
                "sha256": self.digest(self.windows.parent / "asl-client-windows-x86_64.release-key.ed25519"),
            },
            "public_key_pem": {
                "path": (
                self.windows.parent / "asl-client-windows-x86_64.release-key.pem"
                ).relative_to(self.bundle).as_posix(),
                "sha256": self.digest(self.windows.parent / "asl-client-windows-x86_64.release-key.pem"),
            },
            "sha256_sidecar": {
                "path": (
                self.windows.parent / "asl-client-windows-x86_64.sha256"
                ).relative_to(self.bundle).as_posix(),
                "sha256": self.digest(self.windows.parent / "asl-client-windows-x86_64.sha256"),
            },
            "public_key_sha256": self.fingerprint,
        }
        linux_receipt = self._write_linux_receipt_for_inventory()
        inventory = {
            "version": 1,
            "integrity": "self-signed-ed25519",
            "client_release_key_sha256": self.fingerprint,
            "release_signatures": [windows_receipt, linux_receipt],
        }
        (self.bundle / "client-packages.json").write_text(
            json.dumps(inventory),
            encoding="utf-8",
        )

    def _write_linux_receipt_for_inventory(self) -> dict:
        import json

        directory = self.bundle / "client-packages/signatures/linux-tar"
        directory.mkdir(parents=True, exist_ok=True)
        stem = directory / self.linux.name
        manifest = {
            "format_version": 1,
            "platform": "linux-x86_64-tar-gz",
            "filename": self.linux.name,
            "version": "1.0.0",
            "size": self.linux.stat().st_size,
            "sha256": self.digest(self.linux),
        }
        manifest_bytes = json.dumps(manifest, separators=(",", ":"), sort_keys=True).encode("ascii") + b"\n"
        Path(f"{stem}.manifest.json").write_bytes(manifest_bytes)
        Path(f"{stem}.sig").write_bytes(
            self.key.sign(b"ASL-LINUX-CLIENT-RELEASE-v1\0" + manifest_bytes)
        )
        Path(f"{stem}.release-key.ed25519").write_bytes(self.raw_key)
        self._write_pem(Path(f"{stem}.release-key.pem"))
        checksum = Path(f"{stem}.sha256")
        checksum.write_text(f"{self.digest(self.linux)}  {self.linux.name}\n", encoding="ascii")
        return {
            "platform": "linux-x86_64-tar-gz",
            "domain": "ASL-LINUX-CLIENT-RELEASE-v1",
            "artifact": {
                "path": self.linux.relative_to(self.bundle).as_posix(),
                "sha256": self.digest(self.linux),
            },
            "manifest": {
                "path": Path(f"{stem}.manifest.json").relative_to(self.bundle).as_posix(),
                "sha256": self.digest(Path(f"{stem}.manifest.json")),
            },
            "signature": {
                "path": Path(f"{stem}.sig").relative_to(self.bundle).as_posix(),
                "sha256": self.digest(Path(f"{stem}.sig")),
            },
            "public_key_raw": {
                "path": Path(f"{stem}.release-key.ed25519").relative_to(self.bundle).as_posix(),
                "sha256": self.digest(Path(f"{stem}.release-key.ed25519")),
            },
            "public_key_pem": {
                "path": Path(f"{stem}.release-key.pem").relative_to(self.bundle).as_posix(),
                "sha256": self.digest(Path(f"{stem}.release-key.pem")),
            },
            "sha256_sidecar": {
                "path": checksum.relative_to(self.bundle).as_posix(),
                "sha256": self.digest(checksum),
            },
            "public_key_sha256": self.fingerprint,
        }

    def test_valid_windows_and_linux_receipts_select_current_platform(self) -> None:
        windows = verify_client_bundle(self.bundle, "windows", "x86_64", self.raw_key)
        linux = verify_client_bundle(self.bundle, "linux", "x86_64", self.raw_key)
        self.assertEqual(windows.path, self.windows)
        self.assertEqual(windows.version, "1.0.0")
        self.assertEqual(linux.path, self.linux)
        self.assertEqual(linux.version, "1.0.0")

    def test_modified_package_is_rejected_before_installer_invocation(self) -> None:
        self.windows.write_bytes(b"tampered")
        archive = self._write_bundle_archive()
        public_key = self.root / "pinned.ed25519"
        public_key.write_bytes(self.raw_key)
        args = self._install_args(archive, public_key)
        with mock.patch.object(asl_bootstrap, "install_windows") as installer:
            with self.assertRaisesRegex(BundleError, "SHA-256"):
                asl_bootstrap.install_client_bundle(args)
        installer.assert_not_called()

    def test_valid_signed_bundle_reaches_existing_platform_installer(self) -> None:
        archive = self._write_bundle_archive()
        public_key = self.root / "pinned.ed25519"
        public_key.write_bytes(self.raw_key)
        args = self._install_args(archive, public_key)
        expected_release = self.root / "installed-release"
        with mock.patch.object(
            asl_bootstrap,
            "install_windows",
            return_value=expected_release,
        ) as installer:
            result = asl_bootstrap.install_client_bundle(args)

        self.assertEqual(result, 0)
        installer.assert_called_once()
        self.assertEqual(installer.call_args.args[0].name, self.windows.name)
        self.assertFalse(installer.call_args.kwargs["launch"])

    def test_invalid_ed25519_signature_is_rejected_before_installer_invocation(self) -> None:
        import json

        signature_path = self.windows.parent / "asl-client-windows-x86_64.manifest.sig"
        signature_path.write_bytes(bytes(64))
        inventory_path = self.bundle / "client-packages.json"
        inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
        signature_record = inventory["release_signatures"][0]["signature"]
        signature_record["sha256"] = self.digest(signature_path)
        inventory_path.write_text(json.dumps(inventory), encoding="utf-8")
        archive = self._write_bundle_archive()
        public_key = self.root / "pinned.ed25519"
        public_key.write_bytes(self.raw_key)
        args = self._install_args(archive, public_key)
        with mock.patch.object(asl_bootstrap, "install_windows") as installer:
            with self.assertRaisesRegex(BundleError, "signature verification failed"):
                asl_bootstrap.install_client_bundle(args)
        installer.assert_not_called()

    def test_wrong_embedded_key_is_rejected(self) -> None:
        with self.assertRaisesRegex(BundleError, "fingerprint"):
            verify_client_bundle(self.bundle, "windows", "x86_64", bytes(32))

    def test_bootstrap_selects_embedded_bundle_without_manual_bundle_argument(self) -> None:
        import argparse

        args = argparse.Namespace(client_bundle=None, client_bundle_url=None)
        embedded = self.root / "client-install-bundle.zip"
        embedded.write_bytes(b"embedded bundle")

        selected, url = asl_bootstrap.select_client_bundle_source(args, embedded)

        self.assertEqual(selected, embedded)
        self.assertIsNone(url)

    def test_bootstrap_rejects_two_explicit_bundle_sources(self) -> None:
        import argparse

        args = argparse.Namespace(
            client_bundle=self.root / "client.zip",
            client_bundle_url="https://example.invalid/client.zip",
        )
        with self.assertRaisesRegex(asl_bootstrap.BootstrapError, "exactly one"):
            asl_bootstrap.select_client_bundle_source(args, self.root / "embedded.zip")

    def test_path_traversal_in_inventory_is_rejected(self) -> None:
        import json

        path = self.bundle / "client-packages.json"
        inventory = json.loads(path.read_text(encoding="utf-8"))
        inventory["release_signatures"][0]["artifact"]["path"] = "../outside.zip"
        path.write_text(json.dumps(inventory), encoding="utf-8")
        with self.assertRaisesRegex(BundleError, "unsafe"):
            verify_client_bundle(self.bundle, "windows", "x86_64", self.raw_key)

    def _write_bundle_archive(self) -> Path:
        archive_path = self.root / "client-install-bundle.zip"
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for path in self.bundle.rglob("*"):
                if path.is_file():
                    archive.write(path, path.relative_to(self.bundle).as_posix())
        return archive_path

    def _install_args(self, archive: Path, public_key: Path):
        import argparse

        return argparse.Namespace(
            client_bundle=archive,
            client_bundle_url=None,
            client_release_public_key=public_key,
            install_root=self.root / "install",
            asl_home=self.root / "data",
            no_launch=True,
            skip_system_dependencies=True,
        )


if __name__ == "__main__":
    unittest.main()
