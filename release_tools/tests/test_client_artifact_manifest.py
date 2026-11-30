from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from release_tools.client_artifact import (
    ClientArtifactError,
    build_manifest,
    canonical_manifest,
    verify_manifest_file,
)


class ClientArtifactManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.artifact = self.root / "asl-client-linux-x86_64-1.0.0.tar.gz"
        self.artifact.write_bytes(b"client artifact")
        self.manifest = self.root / f"{self.artifact.name}.manifest.json"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_manifest_binds_platform_filename_size_version_and_hash(self) -> None:
        document = build_manifest(self.artifact)
        self.manifest.write_bytes(canonical_manifest(document))

        verified = verify_manifest_file(self.artifact, self.manifest)

        self.assertEqual(verified["platform"], "linux-x86_64-tar-gz")
        self.assertEqual(verified["version"], "1.0.0")

    def test_manifest_rejects_artifact_tampering(self) -> None:
        self.manifest.write_bytes(canonical_manifest(build_manifest(self.artifact)))
        self.artifact.write_bytes(b"tampered")

        with self.assertRaisesRegex(ClientArtifactError, "does not match"):
            verify_manifest_file(self.artifact, self.manifest)

    def test_manifest_rejects_unsupported_artifact_names(self) -> None:
        unsupported = self.root / "client.tar.gz"
        unsupported.write_bytes(b"x")

        with self.assertRaisesRegex(ClientArtifactError, "filename"):
            build_manifest(unsupported)


if __name__ == "__main__":
    unittest.main()
