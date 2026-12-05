# Automatic Relay Discovery

## Research result

Public IPFS/libp2p participation in mainland China does not imply that those
peers expose Circuit Relay v2. Discovery nodes, gateways, storage providers,
BitTorrent DHT peers, and relay servers are different roles.

The public `bootstrap.libp2p.io` DNS records currently resolve to Singapore,
Europe, and North America. A reservation attempt against the Singapore
bootstrap peer completed as `RelayUnavailable`, confirming that bootstrap does
not imply relay service. No maintained mainland-China Circuit Relay v2 list was
found with a verifiable operator, stable multiaddr, and reservation test.

Public delegated-routing records do expose active relay endpoints. Twenty-four
peer-bound TCP endpoints returned a successful Circuit Relay v2 reservation
directly from the current mainland-China network without a VPN. They are now
shipped as bounded fallbacks in `crates/asl-app/src/relay_candidates.rs`; the
client keeps up to sixteen active and retains the rest as the recommendation
pool. They are not ASL-operated and carry no uptime promise.

References:

- <https://github.com/libp2p/specs/blob/master/relay/circuit-v2.md>
- <https://github.com/libp2p/rust-libp2p/tree/master/examples/relay-server>
- <https://github.com/ipfs/kubo/blob/master/config/bootstrap_peers.go>

## Implemented relay policy

Every ASL client includes both the Circuit Relay v2 client and server
behaviour. A client only advertises relay service after libp2p has a confirmed
public external address. The relay remains bounded by reservation, circuit
duration, and circuit byte limits.

Reconnect order is deterministic:

1. Direct or self-hosted connectivity.
2. The last successful relay reservations saved by this profile, up to four.
3. The stable recommended pool, up to sixteen shared entries.
4. If all fail, report the route failure and wait for both users to authorize
   and verify a new relay endpoint through the local Agent.

An IP, Wi-Fi, or NAT change invalidates routes rather than the contact. The
client republishes fresh direct listeners, renews relay reservations, and
reruns AutoNAT/DCUtR. Hole punching may run again, but a new invitation is not
required.

Every signed short-code or PAKE invitation carries at most two relay hints
already confirmed by the inviter, or the first two reservation-tested fallbacks
when no live report is available. The importing Agent reserves those hints
before its normal peer and relay search. This keeps first contact deterministic
without exposing node addresses as a user setup task.

The fallback list has a stable order and every client reserves the same first
sixteen entries when it has capacity. Two installed clients therefore share an
overlapping relay set without needing to guess the same random node. Relay
routes are also attempted in reservation order, not hash order.

## Current evidence boundary

The relay server/client path, last-successful relay reuse, deterministic route
order, and all twenty-four public fallback reservations have been tested
locally. Two-machine NAT traversal still requires live end-to-end acceptance;
this document does not claim that test has passed.
