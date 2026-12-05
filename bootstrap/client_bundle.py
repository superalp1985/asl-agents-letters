from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


class BundleError(RuntimeError):
    pass


@dataclass(frozen=True)
class VerifiedClientAsset:
    path: Path
    platform: str
    version: str
    sha256: str


def _bundle_file(root: Path, record: Any, label: str) -> Path:
    if not isinstance(record, dict) or not isinstance(record.get("path"), str):
        raise BundleError(f"invalid {label} path record")
    relative = PurePosixPath(record["path"])
    if (
        relative.is_absolute()
        or not relative.parts
        or any(part in {"", ".", ".."} for part in relative.parts)
        or "\\" in record["path"]
    ):
        raise BundleError(f"unsafe {label} path")
    path = root.joinpath(*relative.parts)
    if path.is_symlink() or not path.is_file():
        raise BundleError(f"{label} is missing or unsafe")
    try:
        path.resolve(strict=True).relative_to(root.resolve(strict=True))
    except ValueError as error:
        raise BundleError(f"{label} escapes the client bundle") from error
    expected_hash = record.get("sha256")
    if not isinstance(expected_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_hash):
        raise BundleError(f"invalid {label} SHA-256")
    if _sha256(path) != expected_hash:
        raise BundleError(f"{label} SHA-256 mismatch")
    return path


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while block := source.read(1024 * 1024):
            digest.update(block)
    return digest.hexdigest()


def _signed_manifest(
    root: Path,
    entry: dict[str, Any],
    raw_public_key: bytes,
    artifact: Path,
    platform: str,
) -> tuple[dict[str, Any], Path]:
    manifest_path = _bundle_file(root, entry.get("manifest"), "release manifest")
    signature_path = _bundle_file(root, entry.get("signature"), "release signature")
    key_path = _bundle_file(root, entry.get("public_key_raw"), "release public key")
    if key_path.read_bytes() != raw_public_key:
        raise BundleError("release receipt public key does not match the bootstrap key")
    signature = signature_path.read_bytes()
    if len(signature) != 64:
        raise BundleError("Ed25519 release signature has an invalid size")
    manifest_bytes = manifest_path.read_bytes()
    domain = entry.get("domain")
    if platform == "windows-x86_64":
        if domain != "ASL-WINDOWS-UPDATE-v1":
            raise BundleError("Windows release signature domain is invalid")
    elif domain != "ASL-LINUX-CLIENT-RELEASE-v1":
        raise BundleError("Linux release signature domain is invalid")
    try:
        Ed25519PublicKey.from_public_bytes(raw_public_key).verify(
            signature,
            domain.encode("ascii") + b"\0" + manifest_bytes,
        )
    except Exception as error:
        raise BundleError("client package signature verification failed") from error
    try:
        manifest = json.loads(manifest_bytes)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise BundleError("signed client manifest is invalid JSON") from error

    artifact_sha = _sha256(artifact)
    artifact_size = artifact.stat().st_size
    if platform == "windows-x86_64":
        expected = {
            "format_version": 1,
            "platform": platform,
            "archive_bytes": artifact_size,
            "sha256": artifact_sha,
        }
        if any(manifest.get(name) != value for name, value in expected.items()):
            raise BundleError("signed Windows manifest does not describe the package")
        version = manifest.get("version")
    else:
        expected = {
            "format_version": 1,
            "platform": platform,
            "filename": artifact.name,
            "size": artifact_size,
            "sha256": artifact_sha,
        }
        if any(manifest.get(name) != value for name, value in expected.items()):
            raise BundleError("signed Linux manifest does not describe the package")
        version = manifest.get("version")
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise BundleError("signed client version is invalid")
    if entry.get("artifact", {}).get("sha256") != artifact_sha:
        raise BundleError("client inventory package hash does not match")
    sidecar = _bundle_file(root, entry.get("sha256_sidecar"), "package SHA-256 sidecar")
    lines = sidecar.read_text(encoding="ascii").splitlines()
    if lines != [f"{artifact_sha}  {artifact.name}"]:
        raise BundleError("package SHA-256 sidecar does not match the package")
    return manifest, signature_path


def verify_client_bundle(
    bundle: Path,
    os_name: str,
    arch: str,
    raw_public_key: bytes,
) -> VerifiedClientAsset:
    root = bundle.resolve(strict=True)
    if not root.is_dir() or len(raw_public_key) != 32:
        raise BundleError("invalid client bundle or pinned Ed25519 key")
    inventory_path = root / "client-packages.json"
    if inventory_path.is_symlink() or not inventory_path.is_file():
        raise BundleError("client-packages.json is missing or unsafe")
    try:
        inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise BundleError("client package inventory is invalid") from error
    fingerprint = hashlib.sha256(raw_public_key).hexdigest()
    if (
        not isinstance(inventory, dict)
        or inventory.get("version") != 1
        or inventory.get("integrity") != "self-signed-ed25519"
        or inventory.get("client_release_key_sha256") != fingerprint
    ):
        raise BundleError("client inventory release-key fingerprint does not match")

    platform = f"{os_name}-{arch}"
    if os_name == "linux":
        platform = f"linux-{arch}-tar-gz"
    matches = [
        item
        for item in inventory.get("release_signatures", [])
        if isinstance(item, dict) and item.get("platform") == platform
    ]
    if len(matches) != 1:
        raise BundleError(f"expected exactly one signed client package for {platform}")
    entry = matches[0]
    artifact = _bundle_file(root, entry.get("artifact"), "client package")
    manifest, _ = _signed_manifest(root, entry, raw_public_key, artifact, platform)
    return VerifiedClientAsset(
        path=artifact,
        platform=platform,
        version=str(manifest["version"]),
        sha256=_sha256(artifact),
    )
