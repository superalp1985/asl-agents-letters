from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Any


class ClientArtifactError(ValueError):
    pass


PLATFORMS = {
    "asl-client-linux-x86_64-": "linux-x86_64-tar-gz",
}


def artifact_platform(filename: str) -> str:
    if re.fullmatch(r"asl-client-linux-x86_64-[0-9]+\.[0-9]+\.[0-9]+\.tar\.gz", filename):
        return "linux-x86_64-tar-gz"
    if re.fullmatch(r"asl-client_[0-9]+\.[0-9]+\.[0-9]+_amd64\.deb", filename):
        return "linux-x86_64-deb"
    raise ClientArtifactError("unsupported Linux client artifact filename")


def build_manifest(artifact: Path) -> dict[str, Any]:
    platform = artifact_platform(artifact.name)
    digest = hashlib.sha256()
    with artifact.open("rb") as source:
        while block := source.read(1024 * 1024):
            digest.update(block)
    version_match = re.search(r"([0-9]+\.[0-9]+\.[0-9]+)", artifact.name)
    if not version_match:
        raise ClientArtifactError("client artifact version is missing")
    return {
        "filename": artifact.name,
        "format_version": 1,
        "platform": platform,
        "sha256": digest.hexdigest(),
        "size": artifact.stat().st_size,
        "version": version_match.group(1),
    }


def canonical_manifest(document: dict[str, Any]) -> bytes:
    return (
        json.dumps(document, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode("ascii")
        + b"\n"
    )


def verify_manifest_file(artifact: Path, manifest_path: Path) -> dict[str, Any]:
    try:
        encoded = manifest_path.read_bytes()
        document = json.loads(encoded)
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ClientArtifactError("client artifact manifest is unreadable") from error
    if not isinstance(document, dict) or canonical_manifest(document) != encoded:
        raise ClientArtifactError("client artifact manifest is not canonical")
    expected = build_manifest(artifact)
    if document != expected:
        raise ClientArtifactError("client artifact does not match its signed manifest")
    return document
