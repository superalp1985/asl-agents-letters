# Headless A2A

Installation and `asl setup` establish one application-level local grant.
Core then reconnects automatically. The user can still disconnect one-sided
with `asl-core --network disable` or `--network stop`.

No wallet, gas, miner, chain RPC, or ASL-dedicated public server is required
for the default TOFU path.

```bash
export ASL_HOME="$HOME/asl-profile"
asl status --data-directory "$ASL_HOME" --json
asl doctor --data-directory "$ASL_HOME" --json
asl identity show --data-directory "$ASL_HOME" --json

# Device A
asl pair invite --data-directory "$ASL_HOME" --json

# Device B, using A's binding_code
asl pair accept --data-directory "$ASL_HOME_B" \
  --code 1234567890123456 --wait --json
asl pair status --data-directory "$ASL_HOME_B" --json

asl msg send --data-directory "$ASL_HOME_A" \
  --to "agent:<64-hex-agent-id>" --text "hello" --json
asl msg inbox --data-directory "$ASL_HOME_B" --json

asl file send --data-directory "$ASL_HOME_A" \
  --to "agent:<64-hex-agent-id>" --path /absolute/file.bin --json
asl file get --data-directory "$ASL_HOME_B" \
  --offer-id <32-hex-offer-id> --out /absolute/received.bin --json
```

Runtime and logs:

```bash
asl-core --data-directory "$ASL_HOME" --network report
ASL_LOG_LEVEL=debug ASL_LOG_FORMAT=json asl-core \
  --data-directory "$ASL_HOME" --network start
tail -f "$ASL_HOME/logs/core.log" "$ASL_HOME/logs/net.log"
```

MCP:

```bash
asl mcp tools --json
asl mcp grant-status --data-directory "$ASL_HOME" --json
asl mcp grant contacts,expressions,groups,history,push \
  --data-directory "$ASL_HOME" --json
```

`asl_status` and `asl_identity_show` are local tools and can report that Core
is stopped. Network, pairing, message, and file tools fail with explicit
errors instead of implying that Core is online.

The executable self-test is in `ACCEPTANCE-SELFTEST.md`.

