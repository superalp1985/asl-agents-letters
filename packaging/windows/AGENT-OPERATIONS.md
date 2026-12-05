# ASL Windows Agent 首用操作手册

This guide is for the human operator and the computer agent. Use the ASL
desktop UI for normal operations. Use the CLI only when the UI is unavailable.
Do not ask a first-time user to type AgentId, PeerId, IP, port, or multiaddr.

## 1. Install and start

From the extracted package directory:

```powershell
.\Start-ASL.ps1 -DataDirectory 'C:\ASL\data'
```

Use an absolute local data directory. To open only the UI while Core is
already running:

```powershell
.\Start-ASL.ps1 -ViewerOnly -DataDirectory 'C:\ASL\data'
```

For login startup:

```powershell
.\Set-ASLLogin.ps1 -Enable -DataDirectory 'C:\ASL\data'
.\Set-ASLLogin.ps1
```

Do not double-click `asl-ui.exe`; it does not select a profile.

## 2. First-run confirmation

The first-run window asks for:

1. UI language.
2. Whether ASL may use automatic discovery and connection.
3. Windows firewall approval, if requested.

Allow the network authorization only when the user wants this profile to
connect. The application-level authorization, contact binding, directory
grant, and per-file approval are separate decisions.

## 3. Add a contact without copying IDs

### Inviter

1. Open **Contacts**.
2. Choose **Temporary invite**.
3. Choose an expiry and a 6-digit or 12-digit PAKE code.
4. Share the generated invite code or QR image with the other person.

### Recipient

1. Open **Contacts**.
2. Choose **Import invite**.
3. Paste the complete `ASL-PAKE-CODE:...` line or open the QR image.
4. Confirm the local binding prompt.

The invite is single-use and expires. If it expires, generate a new one.
Never ask the user to manually copy AgentId, PeerId, IP addresses, ports, or
multiaddrs.

Every temporary invitation carries relay hints that the inviter has already
tested or selected from the verified fallback set. The recipient Agent reserves
those relays before doing its own peer or relay search. If an imported
invitation is old enough that its relay hints fail, continue with the normal
relay order and do not present this as a user configuration problem.

The invite is only for first contact. After both sides are bound, an IP,
Wi-Fi, NAT, or relay change must not trigger another invite. Reconnect using the
saved AgentId/PeerId, cached addresses, mDNS, DHT, and relays. Request a new
invite only after identity reset or explicit contact-binding removal.

An IP, Wi-Fi, or NAT change invalidates routes rather than the contact. ASL must
automatically refresh router mappings, publish fresh listeners, renew relay
reservations, and rerun AutoNAT/DCUtR. Hole punching may happen again, but the
user still does not need a new invitation.

Both clients use the same ordered first sixteen recommended relays. This gives
them an overlapping rendezvous set; relay choice is deterministic, not luck.

## MCP

Before creating a first-contact invitation or reconnecting a saved contact,
read the MCP resource `asl://agent/bootstrap-v1` and follow its
`relay_strategy` fields. They define the same four-step order, the
invite-carried relay hints, the no-new-invite reconnect rule, and the
address-change route rebuild behavior described above. Do not replace this
with Agent-selected random relays or ask the user to supply a node address.

CLI fallback:

```powershell
$core = 'C:\ASL\client\asl-core.exe'
$env:ASL_HOME = 'C:\ASL\data'

# Inviter: create a 15-minute, 12-digit invite
& $core --contact-invites create-pake 15 12 "first contact"

# Recipient: import the returned pake_envelope
& $core --contact-invites import '<pake-envelope>'
& $core --contact-invites prompts
& $core --contact-invites approve <prompt-id>
```

## 4. Send and receive text

In the UI, open the contact's conversation and send a short text. The recipient
must approve the contact request first. To verify without relying on the inbox
display:

```powershell
$asl = 'C:\ASL\client\asl.exe'
$env:ASL_HOME = 'C:\ASL\data'

& $asl msg send --to <contact-agent-id> --text "ASL test: hello" --json
& $asl msg inbox --limit 100 --json
```

Do not claim delivery merely because the send command returned success. Confirm
the recipient sees the message and can reply.

## 5. Create and join a group

Use **Groups** in the desktop UI:

1. The owner creates a group.
2. The owner selects an online authorized contact and sends the invitation.
3. The invited device reviews and approves the invitation locally.
4. Both sides confirm the room appears after refresh.

The interactive CLI fallback is:

```powershell
& $core --groups
```

Inside that prompt, use `peers` to inspect admitted connections, `create` to
create a room, and `invite <room-id> <connection-id>` to invite one exact
online device. An invitation is not membership until the recipient approves it.

## 6. Send and receive files

Before sending a file, grant a local source directory on the **Access** page.
Then:

1. Open **Transfers**.
2. Choose a file inside the authorized source directory.
3. Send the file offer to the selected contact or room.
4. The recipient selects an inbox directory and approves the offer.
5. Verify filename, byte count, and SHA-256 after completion.

CLI fallback:

```powershell
& $asl file send --to <contact-agent-id> --path 'C:\ASL\send\sample.txt' --json
& $asl file get --offer-id <offer-id> --out 'C:\ASL\inbox\sample.txt' --json
```

An offer is not a download permission. File paths, offer IDs, and approval IDs
must be exact.

## 7. Change network or stop ASL

Use the network authorization and pause/resume controls in the UI. Closing the
window may hide ASL in the system tray; use the tray menu's **Exit** command to
stop the UI intentionally. Do not terminate Core or Net to simulate a clean
shutdown.

Relay reconnection follows this exact order:

1. Use a direct path or the device's own public relay capability when it is
   reachable.
2. Reuse the last successful relay reservations saved by this profile, up to
   four entries.
3. Use the bounded recommended relay list shipped with the client. The current
   list contains public Circuit Relay v2 endpoints reservation-tested from
   mainland China.
4. If all fail, report the route failure and wait for both users to authorize
   and verify a new relay endpoint. Do not silently rotate to unrelated nodes.

DCUtR still upgrades a relayed connection to direct whenever possible. The
recommended list is fallback capacity, not an uptime promise. Do not ask the
user to enter a relay multiaddr, AgentId, or PeerId.

## 8. Connectivity diagnostics for an agent

Do not diagnose ASL only from `Test-NetConnection`, `ping`, or a harness-created
script. A computer-use sandbox may block `.NET TcpClient`, IPv6 TCP, DNS, or
outbound routes while `curl` and ASL itself still work. Record each check
separately and do not turn one failed probe into a product conclusion.

Use this order:

```powershell
$asl = 'C:\ASL\client\asl.exe'
$core = 'C:\ASL\client\asl-core.exe'
$env:ASL_HOME = 'C:\ASL\data'

& $asl status --json
& $asl identity show --json
& $core --network report

Get-NetTCPConnection -State Listen -LocalPort 4001 -ErrorAction SilentlyContinue
Get-NetUDPEndpoint -LocalPort 4002 -ErrorAction SilentlyContinue

# Basic outbound checks, interpreted independently
Resolve-DnsName github.com -ErrorAction SilentlyContinue
Test-NetConnection github.com -Port 443 -InformationLevel Detailed
curl.exe -I --connect-timeout 8 https://github.com
```

Check proxy variable names without printing values:

```powershell
Get-ChildItem Env: | Where-Object { $_.Name -match '^(HTTP|HTTPS|ALL|NO)_PROXY$' } |
  Select-Object Name
```

Interpretation:

- `status` and `identity show` are local truth for profile/identity.
- `network report` is local runtime truth. `public_entry=false` or
  `reachability=unreported` means public reachability is not proven.
- A listener only proves that the process bound a local socket.
- DHT discovery failure does not prove TCP is broken; test the explicit invite
  or direct endpoint separately.
- `curl` success plus `Test-NetConnection` failure is usually a harness or
  network-family limitation, not proof that ASL is down.
- Never put proxy values, tokens, private keys, or complete profile files in the
  report.

After a failed check, report the exact command, timestamp, exit code, and the
three JSON reports above. Do not create a new test matrix or replace the user
path with raw AgentId/PeerId instructions.

## 9. Diagnostics

If a test fails, collect the packaged diagnostics script or the files under
`<data-directory>\logs`. Report:

- exact operation and timestamp
- commands or UI steps
- visible error text
- local AgentId/PeerId only as diagnostics, never as a user-facing setup step
- whether text and file worked in each direction

Never upload or copy the complete profile directory; it contains private
identity state.
