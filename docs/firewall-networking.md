# ASL firewall and direct-connect policy

ASL uses two connection modes:

1. **Outbound/relay (default product direction)**. The client does not accept
   unsolicited inbound traffic. It connects outbound to configured relays and
   bootstrap peers, uses AutoNAT and DCUtR to attempt a direct upgrade, and
   falls back to a relay when direct traversal fails.
2. **Explicit direct mode**. A local user authorizes an exact Windows Firewall
   rule for the AppContainer `asl-net.exe` identity. Only TCP 4001 and UDP 4002
   are opened.

Firewall changes are never silent. Windows direct mode starts one UAC-approved
helper. The rule is scoped to the stable AppContainer package SID, executable
path and fixed ports. ASL does not disable Windows Firewall, open an ephemeral
port range, or require router UPnP.

## Windows commands

Set the profile being configured:

```powershell
$env:ASL_HOME = '<absolute ASL data directory>'
```

Allow direct access on home/work networks:

```powershell
asl-core.exe --network direct on private,domain
```

Allow direct access on a public cloud host:

```powershell
asl-core.exe --network direct on public
```

Inspect rules and saved settings:

```powershell
asl-core.exe --network direct status
```

Remove the direct-access rules and return to outbound-only behavior:

```powershell
asl-core.exe --network direct off
```

The setting applies on the next Core start. In the desktop UI, the same
operations are available on the Nodes page.

## Cloud host checklist

For a public Windows host used as a direct test peer:

1. Run `asl-core.exe --network direct on public` and approve UAC.
2. Restart Core.
3. Open the cloud provider's security-group ingress for:
   - TCP 4001
   - UDP 4002
4. Confirm the rules with `asl-core.exe --network direct status`.
5. Clients that initiate connections outbound do not need their own inbound
   firewall exception.

The cloud provider security group cannot be modified by ASL. Configure it
through the provider console, CLI or an Agent that already has narrowly scoped
cloud API credentials.

## Relay-only deployments

A public Linux infrastructure node should expose only the relay transport and
bootstrap ports selected by the operator. Client devices remain outbound-only.
Do not publish production relay addresses in source code; supply them through
the signed network seed or local network settings.

## Current boundaries

- Windows AppContainer direct rules and UAC flow require real-host acceptance.
- Corporate group policy or third-party endpoint firewalls can override local
  rules.
- Symmetric NAT can prevent hole punching even when both clients are correctly
  configured; relay fallback is required.
- MSIX `windows.firewallRules` remains a possible future packaging improvement,
  but the portable ZIP uses the explicit helper above.
