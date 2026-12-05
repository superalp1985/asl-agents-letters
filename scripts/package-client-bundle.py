#!/usr/bin/env python3
"""Create one deterministic archive for the signed ASL client packages."""

from __future__ import annotations

import argparse
import json
from pathlib import Path, PurePosixPath
import stat
import sys
import zipfile


class BundleArchiveError(ValueError):
    pass


def _inventory_path(root: Path, record: object) -> Path:
    if not isinstance(record, dict) or not isinstance(record.get("path"), str):
        raise BundleArchiveError("client inventory contains an invalid path record")
    relative = PurePosixPath(record["path"])
    if (
        relative.is_absolute()
        or not relative.parts
        or any(part in {"", ".", ".."} for part in relative.parts)
        or "\\" in record["path"]
    ):
        raise BundleArchiveError(f"client inventory contains an unsafe path: {record['path']}")
    path = root.joinpath(*relative.parts)
    if path.is_symlink() or not path.is_file():
        raise BundleArchiveError(f"client inventory input is missing or unsafe: {path}")
    try:
        path.resolve(strict=True).relative_to(root)
    except ValueError as error:
        raise BundleArchiveError(f"client inventory input escapes the output: {path}") from error
    return path


def _platform_inputs(root: Path, inventory_path: Path, platform: str) -> tuple[list[Path], bytes]:
    expected_platform = {
        "windows": "windows-x86_64",
        "linux": "linux-x86_64-tar-gz",
    }[platform]
    try:
        inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise BundleArchiveError("client package inventory is invalid") from error
    if not isinstance(inventory, dict) or not isinstance(inventory.get("release_signatures"), list):
        raise BundleArchiveError("client package inventory has no signed release records")
    receipts = [
        record
        for record in inventory["release_signatures"]
        if isinstance(record, dict) and record.get("platform") == expected_platform
    ]
    if len(receipts) != 1:
        raise BundleArchiveError(f"expected one signed {expected_platform} package")

    receipt = receipts[0]
    records = [value for value in receipt.values() if isinstance(value, dict) and "path" in value]
    if not any(record is receipt.get("artifact") for record in records):
        raise BundleArchiveError("signed release record does not identify its package")
    members = [_inventory_path(root, record) for record in records]
    if len({path.relative_to(root) for path in members}) != len(members):
        raise BundleArchiveError("signed release record repeats an input path")

    selected_inventory = dict(inventory)
    selected_inventory["release_signatures"] = [receipt]
    packages = inventory.get("packages")
    if isinstance(packages, list):
        selected_inventory["packages"] = [
            record
            for record in packages
            if isinstance(record, dict) and record.get("platform") == expected_platform
        ]
    selected_inventory.pop("assets", None)
    encoded_inventory = (json.dumps(selected_inventory, indent=2, sort_keys=True) + "\n").encode(
        "utf-8"
    )
    return members, encoded_inventory


def create_bundle(root: Path, output: Path, platform: str | None = None) -> None:
    root = root.resolve(strict=True)
    inventory = root / "client-packages.json"
    packages = root / "client-packages"
    if inventory.is_symlink() or not inventory.is_file():
        raise BundleArchiveError("client-packages.json is missing or unsafe")
    if packages.is_symlink() or not packages.is_dir():
        raise BundleArchiveError("client-packages directory is missing or unsafe")
    if output.exists() or output.is_symlink():
        raise BundleArchiveError(f"refusing to overwrite bundle: {output}")
    if not output.parent.is_dir():
        raise BundleArchiveError("bundle output parent directory must exist")

    inventory_override = None
    if platform is None:
        members = [inventory]
        for path in packages.rglob("*"):
            if path.is_symlink():
                raise BundleArchiveError(f"bundle input contains a symlink: {path}")
            if path.is_file():
                members.append(path)
            elif not path.is_dir():
                raise BundleArchiveError(f"bundle input contains a non-regular entry: {path}")
    elif platform in {"windows", "linux"}:
        signed_members, inventory_override = _platform_inputs(root, inventory, platform)
        members = [inventory, *signed_members]
    else:
        raise BundleArchiveError(f"unsupported client bundle platform: {platform}")
    members.sort(key=lambda path: path.relative_to(root).as_posix())
    temporary = output.with_name(output.name + ".partial")
    if temporary.exists() or temporary.is_symlink():
        raise BundleArchiveError(f"temporary bundle already exists: {temporary}")
    try:
        with zipfile.ZipFile(
            temporary,
            mode="x",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=6,
        ) as archive:
            for path in members:
                relative = PurePosixPath(path.relative_to(root).as_posix())
                if relative.is_absolute() or any(part in {"", ".", ".."} for part in relative.parts):
                    raise BundleArchiveError(f"unsafe bundle path: {relative}")
                info = zipfile.ZipInfo(relative.as_posix(), date_time=(1980, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.create_system = 3
                executable = path.suffix in {".exe", ".sh"} or "/bin/" in f"/{relative.as_posix()}"
                mode = 0o755 if executable else 0o644
                info.external_attr = (stat.S_IFREG | mode) << 16
                if path == inventory and inventory_override is not None:
                    archive.writestr(info, inventory_override)
                else:
                    with path.open("rb") as source, archive.open(info, "w") as destination:
                        while block := source.read(1024 * 1024):
                            destination.write(block)
        output.parent.mkdir(parents=True, exist_ok=True)
        temporary.replace(output)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--platform", choices=("windows", "linux"))
    args = parser.parse_args()
    try:
        create_bundle(args.root, args.output, platform=args.platform)
    except (BundleArchiveError, OSError, zipfile.BadZipFile) as error:
        print(f"package-client-bundle: {error}", file=sys.stderr)
        return 1
    print(args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
