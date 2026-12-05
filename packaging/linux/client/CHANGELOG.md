# ASL 1.0.0 RC8

This build closes the headless A2A gaps reported by the Ubuntu workstation.

## Added

- `asl status`, `asl doctor`, `asl identity show`, `asl --version`.
- `asl pair invite`, `asl pair accept --code ... --wait`, and `asl pair status`.
- TOFU short-code pairing through the existing Mainline DHT provider path,
  expiring contact invitations, automatic sender confirmation for the issued
  invitation, contact binding, contact authorization, and restart persistence.
- `asl msg send` and `asl msg inbox`, backed by an authenticated direct text
  frame and a persisted `direct_messages` table.
- `asl file send` and `asl file get`, backed by the existing local snapshot,
  direct Offer, authenticated fetch, transfer scheduler and inbox grant paths.
- `asl mcp grant`, `asl mcp grant-status`, `asl mcp tools`.
- Persistent per-profile MCP grant file. A normal `asl setup` installs the
  application-level grant for contacts, expressions, groups, history and push.
- MCP tools `asl_status`, `asl_identity_show`, `asl_send_message`,
  `asl_message_inbox`, `asl_send_direct_file`, and `asl_fetch_direct_file`.
- `asl-core --network enable|disable|start|stop|report`.
- Structured logs under `$ASL_HOME/logs/`, `ASL_LOG_LEVEL`, and
  `ASL_LOG_FORMAT=json`.
- `CHANGELOG.md` and `ACCEPTANCE-SELFTEST.md`.

## Fixed

- `asl-core` now accepts `--data-directory` and `--home`; every profile-aware
  command uses the same path vocabulary.
- `asl --version`, `asl-ui --version`, and `asl-net --help` no longer open UI or
  return a generic invalid-message error.
- `ASL_MCP_SCOPE=all` is legal when an MCP host key is present. Without a host
  key, stray MCP variables no longer terminate Core.
- Invalid contact action envelopes remain `failed`; they are not reported as
  `managed_by_supervisor`.
- Existing authorization prevents the first-run network modal from appearing on
  every launch. The startup settings remain available from the toolbar.
- Linux bundles Noto Sans CJK SC and registers it as a proportional and
  monospace fallback.
- Admitted peers update `peers.connection_state` and `addresses_json`; direct
  sessions contribute to the live network report.
- `--migration status` and TOFU `--identity-registration status` now return
  structured JSON.

## Packaging

`source_dirty=true` means the package was built from an uncommitted working
tree. The package is intended for Ubuntu/Windows interoperability testing, not
as a claim that the source tree is a clean tagged release.

