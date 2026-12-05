#!/usr/bin/env python3
"""Backward-compatible Ethereum Mainnet chain-config entry point."""

from __future__ import annotations

import sys

from chain_config import DEFAULT_MAINNET_PROFILE, main as chain_config_main


def main() -> int:
    arguments = sys.argv[1:]
    if "--chain-profile" not in arguments:
        arguments = ["--chain-profile", str(DEFAULT_MAINNET_PROFILE), *arguments]
    return chain_config_main(arguments)


if __name__ == "__main__":
    sys.exit(main())
