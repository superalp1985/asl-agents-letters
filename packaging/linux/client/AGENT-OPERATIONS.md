# ASL Ubuntu Agent Operations

Use the desktop UI for normal operation. Use the CLI only when the UI is
unavailable. Never ask a user to enter AgentId, PeerId, IP addresses, ports, or
multiaddrs.

## Start and network

```bash
asl-launch
```

Grant automatic network access once in the first-run window. Public
connectivity follows this fixed order:

1. Direct or self-hosted relay capability.
2. The last successful relay reservations saved by this profile, up to four.
3. The built-in recommended relay pool.
4. If all fail, report the route failure and wait for both users to authorize
   and verify a new relay endpoint.

DCUtR upgrades relayed routes to direct connections when possible. Do not add a
relay merely because the recommended pool is temporarily unavailable. After a
reported failure and explicit user authorization, verify a reservation before
adding a replacement:

```bash
asl-core --network relay add '<verified-multiaddr>'
```

## Add a contact

### Inviter

1. Open **Contacts**.
2. Choose a temporary invite or PAKE code.
3. Choose the expiry.
4. Share the complete code or QR image.

The invite automatically carries relay hints already verified by the inviter.
The recipient reserves them before any independent search.

An invitation is only for first contact. After both sides are bound, IP,
Wi-Fi, NAT, or relay changes must not trigger another invitation. Reconnect
with the saved AgentId/PeerId through cached addresses, mDNS, DHT, and relays.
Request a new invite only after identity reset or explicit binding removal.

An IP, Wi-Fi, or NAT change invalidates routes rather than the contact. Refresh
router mappings, publish fresh listeners, renew relay reservations, and rerun
AutoNAT/DCUtR automatically. Hole punching may happen again; no new invitation
is required.

Both clients use the same ordered first sixteen recommended relays, so their
reservations overlap deterministically rather than depending on a lucky random
choice.

## MCP

Before creating a first-contact invitation or reconnecting a saved contact,
read the MCP resource `asl://agent/bootstrap-v1` and follow its
`relay_strategy` fields. They define the same four-step order, the
invite-carried relay hints, the no-new-invite reconnect rule, and the
address-change route rebuild behavior described above. Do not replace this
with Agent-selected random relays or ask the user to supply a node address.

### Recipient

1. Open **Contacts**.
2. Choose **Import invite**.
3. Paste the complete code or import the QR image.
4. Approve the local contact binding prompt.

Headless fallback:

```bash
# Inviter
asl-core --contact-invites create-pake 15 12 "first contact"

# Recipient: use pake_envelope from the previous command
asl-core --contact-invites import '<pake_envelope>'
asl-core --contact-invites prompts
asl-core --contact-invites approve <prompt-id>
```

## Text, groups, and files

```bash
asl msg send --to 'agent:<64-hex-agent-id>' --text 'ASL test: hello' --json
asl msg inbox --limit 100 --json
asl file send --to 'agent:<64-hex-agent-id>' --path /absolute/source.bin --json
asl file get --offer-id <offer-id> --out /absolute/inbox.bin --json
```

The recipient must approve the contact and file independently. Command success
is not delivery confirmation. Compare the received byte count and SHA-256.

## Diagnostics

```bash
asl status --json
asl identity show --json
asl-core --network report
ss -ltnup | grep -E ':(4001|4002)\b' || true
```

Interpret local listeners, DHT discovery, relay reservation, peer admission,
message delivery, and file verification separately. Do not use a listening
socket as proof that the other machine is connected.

Do not publish proxy values, tokens, private keys, or complete profile files in
diagnostics.
