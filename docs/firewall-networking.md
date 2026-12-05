# ASL Local Network and Firewall Policy

## Default Connection Flow

On first launch, the startup summary asks whether ASL may discover and connect
automatically. Until approved, the peer network remains paused and no listener
or discovery traffic is started. This application-level approval is separate
from contact pairing, group membership, message handling and file permissions.

After approval:

- Hybrid address policy enables mDNS discovery on the same local network.
- TCP/QUIC listeners bind policy-approved LAN and public interfaces.
- Public peers are found through the general Mainline DHT. On private IPv4
  interfaces, the client requests PCP, UPnP, or NAT-PMP mappings when available.
- The client firewall rules allow only `asl-net.exe`/`asl-net` on TCP 4001 and
  UDP 4002. mDNS UDP 5353 remains limited to local network sources.
- ASL-operated bootstrap, relay, and storage servers are not required.
  Clients prefer direct or self-hosted connectivity, then reuse the profile's
  last successful relay reservations, then try a stable recommended pool of
  public Circuit Relay v2 endpoints reservation-tested from mainland China.
  Both peers reserve the same ordered first 16 recommended relays by default.
  If every route fails, the client reports the failure and waits for both
  users to authorize a replacement. Offline storage remains optional
  community capacity.

mDNS does not cross routers. Public DHT discovery can find peers across routed
networks without ASL-specific seed assets. Router mapping cannot cross CGNAT or
double NAT; in those networks, direct connectivity may require a reachable
volunteer relay.

## System Authorization

The operating-system prompt is used only to install or remove the application's
transport firewall rules:

- Windows binds TCP 4001 and UDP 4002 inbound rules to `asl-net.exe` and its
  stable AppContainer SID. The rules apply to the Domain, Private, and Public
  profiles. The separate mDNS rule remains limited to local network sources.
- Ubuntu adds TCP 4001 and UDP 4002 rules only when UFW is already enabled. It
  adds source-limited mDNS rules and does not enable or reconfigure a disabled
  firewall. If UFW is active, the desktop authorization helper requests the
  required privilege.

If the platform cannot apply its required rules, the application authorization
does not start the peer network. Outbound-only deployments can use relay-only
mode when configured.

## One-Sided Disconnect

Use the Nodes page's **Disconnect and stop reconnecting** action for a device.
The local profile stores the selected full PeerId, closes existing connections,
and blocks new inbound, mDNS, direct and relay dials from this device. It does
not modify the other user's device, contact authorization, group membership or
content grants.

**Allow reconnect** removes this device's local block and retries a recently
discovered LAN address when available. Otherwise the normal discovery and
bootstrap path finds the peer again.

The equivalent local configuration commands are:

```text
asl-core --network peer disconnect <full-PeerId>
asl-core --network peer reconnect <full-PeerId>
```

Pausing the entire peer network remains available separately:

```text
asl-core --network pause on
asl-core --network pause off
```

## Boundaries

- A firewall rule proves only that the host firewall permits matching traffic;
  it does not prove that a remote network, NAT, relay or cloud provider is
  reachable.
- Mainline DHT discovery, router mapping, routed LAN discovery and recommended
  relay fallback still require real-device acceptance.
- Automatic port mapping depends on router support and cannot guarantee
  reachability through CGNAT or double NAT.
- The local block list is device-specific by design. Other devices under the
  same Agent identity must independently change their own connection state.
