#!/usr/bin/env python3
"""Write the installable client artifacts and configuration hashes for a deployment."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

PACKAGE_PLATFORMS = {
    "windows": "windows-x86_64",
    "linux_tar": "linux-x86_64-tar-gz",
    "linux_deb": "linux-x86_64-deb",
}
ASSET_NAMES = {
    "network_seeds": "network-seeds.json",
    "network_seed_public_key": "network-seeds.public-key.hex",
    "network_settings": "network-settings-v1.json",
    "network_identity": "network-identity-v1.json",
    "identity_onboarding": "identity-onboarding-v1.json",
}
OPTIONAL_ASSET_NAMES = {
    "network_seeds",
    "network_seed_public_key",
}


class ManifestError(ValueError):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def file_entry(root: Path, path: Path) -> dict[str, str]:
    root = root.resolve(strict=True)
    if path.is_symlink():
        raise ManifestError(f"manifest inputs must not be symlinks: {path}")
    resolved = path.resolve(strict=True)
    if not resolved.is_file():
        raise ManifestError(f"manifest input is not a regular file: {path}")
    try:
        relative = resolved.relative_to(root)
    except ValueError as error:
        raise ManifestError(f"manifest input is outside the deployment output: {path}") from error
    return {
        "path": relative.as_posix(),
        "sha256": sha256_file(resolved),
    }


def verify_artifact_sha256_sidecar(path: Path, sidecar: Path) -> Path:
    if sidecar.is_symlink() or not sidecar.is_file():
        raise ManifestError(f"package SHA-256 sidecar is missing or unsafe: {sidecar}")
    lines = sidecar.read_text(encoding="ascii").splitlines()
    if len(lines) != 1:
        raise ManifestError(f"package SHA-256 sidecar must contain one line: {sidecar}")
    expected_hash, separator, filename = lines[0].partition("  ")
    if (
        not separator
        or len(expected_hash) != 64
        or any(character not in "0123456789abcdef" for character in expected_hash)
        or filename != path.name
        or expected_hash != sha256_file(path)
    ):
        raise ManifestError(f"package SHA-256 sidecar does not match its artifact: {sidecar}")
    return sidecar


def verify_sha256_sidecar(path: Path) -> Path:
    return verify_artifact_sha256_sidecar(path, Path(f"{path}.sha256"))


def signed_release_inventory(
    root: Path,
    files: dict[str, Path],
    expected_key_sha256: str,
) -> list[dict[str, Any]]:
    if (
        len(expected_key_sha256) != 64
        or any(character not in "0123456789abcdef" for character in expected_key_sha256)
    ):
        raise ManifestError("client release key fingerprint must be lowercase SHA-256")

    windows = files["windows"]
    windows_stem = windows.stem
    windows_directory = windows.parent
    linux_signature_root = root / "client-packages" / "signatures"
    definitions = [
        (
            "windows-x86_64",
            "ASL-WINDOWS-UPDATE-v1",
            windows,
            {
                "manifest": windows_directory / f"{windows_stem}.manifest.json",
                "signature": windows_directory / f"{windows_stem}.manifest.sig",
                "public_key_raw": windows_directory / f"{windows_stem}.release-key.ed25519",
            "public_key_pem": windows_directory / f"{windows_stem}.release-key.pem",
                "sha256_sidecar": windows_directory / f"{windows_stem}.sha256",
            },
            True,
        ),
        (
            "linux-x86_64-tar-gz",
            "ASL-LINUX-CLIENT-RELEASE-v1",
            files["linux_tar"],
            {
                "signature": linux_signature_root / "linux-tar" / f"{files['linux_tar'].name}.sig",
                "manifest": linux_signature_root / "linux-tar" / f"{files['linux_tar'].name}.manifest.json",
                "public_key_pem": linux_signature_root / "linux-tar" / f"{files['linux_tar'].name}.release-key.pem",
                "public_key_raw": linux_signature_root / "linux-tar" / f"{files['linux_tar'].name}.release-key.ed25519",
                "sha256_sidecar": linux_signature_root / "linux-tar" / f"{files['linux_tar'].name}.sha256",
            },
            False,
        ),
        (
            "linux-x86_64-deb",
            "ASL-LINUX-CLIENT-RELEASE-v1",
            files["linux_deb"],
            {
                "signature": linux_signature_root / "linux-deb" / f"{files['linux_deb'].name}.sig",
                "manifest": linux_signature_root / "linux-deb" / f"{files['linux_deb'].name}.manifest.json",
                "public_key_pem": linux_signature_root / "linux-deb" / f"{files['linux_deb'].name}.release-key.pem",
                "public_key_raw": linux_signature_root / "linux-deb" / f"{files['linux_deb'].name}.release-key.ed25519",
                "sha256_sidecar": linux_signature_root / "linux-deb" / f"{files['linux_deb'].name}.sha256",
            },
            False,
        ),
    ]
    inventory = []
    for platform, domain, artifact, materials, windows_manifest in definitions:
        file_entry(root, materials["manifest"])
        try:
            manifest = json.loads(materials["manifest"].read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise ManifestError("client release manifest is missing or invalid") from error
        if windows_manifest:
            if (
                not isinstance(manifest, dict)
                or manifest.get("format_version") != 1
                or manifest.get("platform") != platform
                or manifest.get("archive_bytes") != artifact.stat().st_size
                or manifest.get("sha256") != sha256_file(artifact)
                or not isinstance(manifest.get("version"), str)
            ):
                raise ManifestError("Windows release manifest does not match its package")
        else:
            expected_linux = {
                "format_version": 1,
                "platform": platform,
                "filename": artifact.name,
                "size": artifact.stat().st_size,
                "sha256": sha256_file(artifact),
            }
            if not isinstance(manifest, dict) or any(
                manifest.get(name) != value for name, value in expected_linux.items()
            ) or not isinstance(manifest.get("version"), str):
                raise ManifestError("Linux release manifest does not match its package")
        signature = materials["signature"]
        public_key = materials["public_key_raw"]
        checksum = materials["sha256_sidecar"]
        for name in materials:
            if name not in {"manifest", "signature", "public_key_raw", "sha256_sidecar", "public_key_pem"}:
                raise ManifestError(f"unknown release signature material: {name}")
        if signature.is_symlink() or not signature.is_file() or signature.stat().st_size != 64:
            raise ManifestError(f"release signature must be a 64-byte regular file: {signature}")
        if public_key.is_symlink() or not public_key.is_file() or public_key.stat().st_size != 32:
            raise ManifestError(f"release public key must be a raw 32-byte file: {public_key}")
        if hashlib.sha256(public_key.read_bytes()).hexdigest() != expected_key_sha256:
            raise ManifestError(f"release key fingerprint does not match for {platform}")
        verify_artifact_sha256_sidecar(artifact, checksum)
        entry: dict[str, Any] = {
            "platform": platform,
            "domain": domain,
            "artifact": file_entry(root, artifact),
            "signature": file_entry(root, signature),
            "public_key_raw": file_entry(root, public_key),
            "sha256_sidecar": file_entry(root, checksum),
            "public_key_sha256": expected_key_sha256,
        }
        entry["manifest"] = file_entry(root, materials["manifest"])
        pem = materials["public_key_pem"]
        if pem.is_symlink() or not pem.is_file():
            raise ManifestError(f"release public PEM is missing or unsafe: {pem}")
        entry["public_key_pem"] = file_entry(root, pem)
        inventory.append(entry)
    return inventory


def build_manifest(
    root: Path,
    network_id: str,
    files: dict[str, Path],
    client_release_key_sha256: str | None = None,
) -> dict[str, Any]:
    if not isinstance(network_id, str) or not network_id or len(network_id.encode("utf-8")) > 128:
        raise ManifestError("network_id must contain between 1 and 128 UTF-8 bytes")
    required = {*PACKAGE_PLATFORMS, *ASSET_NAMES.keys() - OPTIONAL_ASSET_NAMES}
    allowed = required | OPTIONAL_ASSET_NAMES
    if not required.issubset(files) or not set(files).issubset(allowed):
        raise ManifestError(
            "manifest requires Windows, Linux tar/deb, network settings and both chain configs"
        )
    if ("network_seeds" in files) != ("network_seed_public_key" in files):
        raise ManifestError("network seeds and their public key must be supplied together")
    if "network_seeds" in files and "network_settings" not in files:
        raise ManifestError("signed network seeds require their rendered network settings")

    packages = []
    for name, platform in PACKAGE_PLATFORMS.items():
        package = {
            "platform": platform,
            **file_entry(root, files[name]),
        }
        if name in {"linux_tar", "linux_deb"}:
            sidecar = verify_sha256_sidecar(files[name])
            package["sha256_sidecar"] = file_entry(root, sidecar)
        packages.append(package)
    assets = {
        name: file_entry(root, path)
        for name, path in files.items()
        if name in ASSET_NAMES
    }
    release_signatures = (
        signed_release_inventory(root, files, client_release_key_sha256)
        if client_release_key_sha256
        else []
    )
    return {
        "version": 1,
        "network_id": network_id,
        "integrity": (
            "self-signed-ed25519"
            if client_release_key_sha256
            else "sha256-integrity-only"
        ),
        "client_release_key_sha256": client_release_key_sha256,
        "packages": packages,
        "assets": assets,
        "release_signatures": release_signatures,
    }


def write_manifest(path: Path, manifest: dict[str, Any]) -> None:
    if not path.parent.is_dir():
        raise ManifestError("client package manifest parent directory must exist")
    encoded = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    if path.is_symlink():
        raise ManifestError(f"refusing to overwrite client package manifest: {path}")
    if path.exists():
        try:
            current = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise ManifestError(f"existing client package manifest is unreadable: {path}") from error
        if current == manifest:
            return
        raise ManifestError(f"existing client package manifest differs from current artifacts: {path}")
    with path.open("x", encoding="utf-8", newline="\n") as output:
        output.write(encoded)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--network-id", required=True)
    parser.add_argument("--windows", required=True, type=Path)
    parser.add_argument("--linux-tar", required=True, type=Path)
    parser.add_argument("--linux-deb", required=True, type=Path)
    parser.add_argument("--network-seeds", type=Path)
    parser.add_argument("--network-seed-public-key", type=Path)
    parser.add_argument("--network-settings", required=True, type=Path)
    parser.add_argument("--network-identity", required=True, type=Path)
    parser.add_argument("--identity-onboarding", required=True, type=Path)
    parser.add_argument("--client-release-key-sha256")
    parser.add_argument("--output", required=True, type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    files = {
        "windows": args.windows,
        "linux_tar": args.linux_tar,
        "linux_deb": args.linux_deb,
        "network_settings": args.network_settings,
        "network_identity": args.network_identity,
        "identity_onboarding": args.identity_onboarding,
    }
    if args.network_seeds is not None:
        files["network_seeds"] = args.network_seeds
    if args.network_seed_public_key is not None:
        files["network_seed_public_key"] = args.network_seed_public_key
    try:
        manifest = build_manifest(
            args.root,
            args.network_id,
            files,
            args.client_release_key_sha256,
        )
        write_manifest(args.output, manifest)
    except (ManifestError, OSError, UnicodeError, ValueError) as error:
        print(f"client-package-manifest: {error}", file=sys.stderr)
        return 1
    print(f"Client package manifest: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
