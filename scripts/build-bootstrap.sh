#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

if [[ $# -ne 3 ]]; then
  printf 'Usage: %s <new-output-directory> <signed-client-bundle.zip> <pinned-public-key.raw>\n' "$0" >&2
  exit 2
fi
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
output="$1"
if [[ "$output" != /* || -e "$output" ]]; then
  printf 'Output must be a new absolute path.\n' >&2
  exit 2
fi
[[ -f "$2" && ! -L "$2" && -f "$3" && ! -L "$3" ]] \
  || { printf 'Bootstrap bundle and public key must be regular files.\n' >&2; exit 1; }
bundle="$(realpath -e -- "$2")"
public_key="$(realpath -e -- "$3")"
[[ "$(wc -c < "$public_key" | tr -d ' ')" -eq 32 ]] \
  || { printf 'The pinned Ed25519 public key must contain exactly 32 raw bytes.\n' >&2; exit 1; }
if [[ "$(uname -s)" != "Linux" ]]; then
  printf 'Build the Linux bootstrap on Linux.\n' >&2
  exit 1
fi
if [[ "$(uname -m)" != "x86_64" ]]; then
  printf 'This build entry currently targets x86_64 Linux.\n' >&2
  exit 1
fi
command -v python3 >/dev/null
python3 -c 'import cryptography, PyInstaller' >/dev/null
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
cp -- "$bundle" "$work/client-install-bundle.zip"
cp -- "$public_key" "$work/asl-client-release-key.ed25519"
python3 -m PyInstaller \
  --noconfirm \
  --clean \
  --onefile \
  --name asl-bootstrap-linux-x86_64 \
  --distpath "$work" \
  --workpath "$work/build" \
  --specpath "$work" \
  --paths "$repo" \
  --add-data "$work/client-install-bundle.zip:." \
  --add-data "$work/asl-client-release-key.ed25519:." \
  "$repo/bootstrap/asl_bootstrap.py"
destination="$output/asl-bootstrap-linux-x86_64"
mkdir -p "$output"
install -m 0755 "$work/asl-bootstrap-linux-x86_64" "$destination"
printf '%s\n' "$destination"
