# ASL Headless A2A Self-Test

Run from a normal user shell. Use absolute profile paths.

## A. Single profile

```bash
export ASL_HOME="$HOME/asl-selftest-a"
asl setup --data-directory "$ASL_HOME" --json
asl status --data-directory "$ASL_HOME" --json
asl identity show --data-directory "$ASL_HOME" --json
asl-core --data-directory "$ASL_HOME" --network enable
asl-core --data-directory "$ASL_HOME" --network start
asl-core --data-directory "$ASL_HOME" --network report
```

Expected:

- setup returns valid JSON with `stage=ready_to_join`.
- status returns schema 54 and a 16-digit binding code.
- network report eventually contains `runtime=running`.
- `$ASL_HOME/logs/core.log` and `$ASL_HOME/logs/net.log` are non-empty.

## B. Two local profiles

Create B on different ports while Core A is stopped:

```bash
export B="$HOME/asl-selftest-b"
asl setup --data-directory "$B" --json
asl-core --data-directory "$B" --network configure listen on 4101 4102
asl-core --data-directory "$B" --network enable
asl-core --data-directory "$B" --network start
```

Both `--network configure listen ...` and the shorter
`--network listen ...` form update the same listener configuration.

Start two Core processes from two terminals, or use the installed systemd
services with distinct profiles.

On A, create a one-time PAKE invite:

```bash
asl-core --data-directory "$HOME/asl-selftest-a" \
  --contact-invites create-pake 5 12 "local A2A self-test"
```

On B, import the returned `pake_envelope`, process the prompt, then approve it
locally:

```bash
asl-core --data-directory "$HOME/asl-selftest-b" \
  --contact-invites import '<pake_envelope>'
asl-core --data-directory "$HOME/asl-selftest-b" \
  --contact-invites prompts
asl-core --data-directory "$HOME/asl-selftest-b" \
  --contact-invites approve <prompt-id>
asl status --data-directory "$HOME/asl-selftest-b" --json
```

Expected:

- A and B eventually show one bound contact;
- no UI was opened;
- restarting both Cores preserves pairing.

## C. Text

Use the full `AgentId` shown by `asl identity show`.

```bash
asl msg send --data-directory "$HOME/asl-selftest-a" \
  --to "agent:<64-hex-agent-id>" --text "hello from A" --json
asl msg inbox --data-directory "$HOME/asl-selftest-b" --json
```

Expected: B's inbox contains `hello from A` with direction `in`.

## D. File

```bash
asl file send --data-directory "$HOME/asl-selftest-a" \
  --to "agent:<64-hex-agent-id>" --path /absolute/path/to/sample.bin --json
```

Take the returned `offer_id` and run immediately on B:

```bash
asl file get --data-directory "$HOME/asl-selftest-b" \
  --offer-id <32-hex-offer-id> --out /absolute/path/to/received.bin --json
sha256sum /absolute/path/to/received.bin
```

Expected: `file get` returns the same byte count and SHA-256 as the source file.

## E. MCP

```bash
asl mcp tools --json
asl mcp grant-status --data-directory "$HOME/asl-selftest-a" --json
```

Expected: the tool catalog lists every tool and its grant. `asl_status` and
`asl_identity_show` remain callable while Core is stopped.

## Important

These commands are not a public Internet deployment or a two-machine human
acceptance report. A physical Ubuntu/Windows run still needs to execute the
same script and preserve the JSON outputs and file hashes.

