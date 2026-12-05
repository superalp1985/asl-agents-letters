# ASL TOFU Admission

## Default

New profiles use TOFU admission. `asl setup` creates the local root identity,
device key, and a root-signed device directory with registry sequence `0`.
It reports `ready_to_start=true` without a chain profile, wallet, RPC endpoint,
faucet, sponsor, or external server.

The first authenticated presentation of an AgentId binds:

- AgentId
- recovered root controller address
- device-directory commitment
- monotonic directory sequence

The binding is stored in `tofu_identity_bindings`. Later sessions and DHT
records must match it. A different controller, a lower sequence, or the same
sequence with different contents freezes the binding and marks the Agent as
`changed`.

## Message Path

TOFU uses `/asl/identity-proof/1.1.0` only when chain admission is configured.
In TOFU mode, the signed device directory travels in optional `hello` field 9.
No chain proof request or RPC call is made. Pairing, direct messages, group
messages, and file transfers use the same local authorization path as chain
profiles; the identity evidence source is different.

## Publication and Discovery

Core periodically publishes the current signed device directory and provides
the AgentId lookup key through Kademlia/Mainline DHT. A failed publication does
not block startup. mDNS and already-known peers remain usable.

## Optional Chain Anchor

Supplying `network-identity-v1.json` and `identity-onboarding-v1.json` keeps
the existing finalized-chain admission path. Chain mode is opt-in and does not
change AgentId or PeerId derivation. Existing chain registrations remain
readable.
