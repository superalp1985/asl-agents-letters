#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec pwsh -NoLogo -NoProfile -NonInteractive \
  -File "$script_dir/asl-self-pay-signer.example.ps1"
