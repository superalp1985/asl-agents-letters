# Ubuntu ASL Network Acceptance

You are operating the Ubuntu client. The goal is to install this build and
perform real two-device ASL communication and file-transfer acceptance.

This build does not include or require ASL-operated bootstrap, relay, or file
storage servers. Public discovery uses the general Mainline DHT. LAN discovery
uses mDNS. When the router supports PCP, UPnP, or NAT-PMP, ASL requests a
transport port mapping automatically. Mainline DHT discovery exposes the
machine's public IP address and transport port to DHT participants.

Connectivity follows one fixed order: direct/self-hosted relay, the last
successful relay reservations, then the built-in recommended pool. If all fail,
report the route failure and wait for both users to authorize a new verified
relay. Every temporary invite carries relay hints already verified by the
inviter; the recipient reserves those hints before reconnecting.

## Install

1. Read this prompt plus `README.md`, `FIRST-CONTACT.md`, and
   `AGENT-OPERATIONS.md`.
2. Confirm Ubuntu 22.04+ and x86_64.
3. Verify the transport SHA-256, extract without running package code, then
   use the verifier shipped inside the archive to check the signed release
   manifest and test-key fingerprint before running the installer:

   ```bash
   sha256sum -c asl-client-linux-x86_64-1.0.0.tar.gz.sha256
   tar -xzf asl-client-linux-x86_64-1.0.0.tar.gz
   cd asl-client-linux-x86_64-1.0.0
   ./verify-release.sh \
     ../asl-client-linux-x86_64-1.0.0.tar.gz \
     ../signatures/tar/asl-client-linux-x86_64-1.0.0.tar.gz.sig \
     ../signatures/tar/asl-client-linux-x86_64-1.0.0.tar.gz.release-key.pem \
     ASL-LINUX-CLIENT-RELEASE-v1 \
     ../signatures/tar/asl-client-linux-x86_64-1.0.0.tar.gz.sha256 \
     a7d2549b7b3444be1e530924e0d731dd3a5974274b8f2cd101337daf58a215f1
   ```

   The signature key is a locally generated test key, not an official
   publisher identity. Compare its fingerprint with the value supplied by
   the owner. The exact signed payload is documented in `VERIFY-RELEASE.md`.

4. Install the bundled dependencies and client:

   ```bash
   ./install.sh --install-system-dependencies
   "$HOME/.local/bin/asl-launch"
   ```

5. In the first-run dialog, authorize automatic discovery and connection.
   Record what the app reports for listener, Mainline discovery, router mapping,
   chain identity readiness, and peer admission.

## Two-device acceptance

Use the other real ASL machine as the peer. Do not start or configure any
ASL-specific bootstrap, relay, storage, fixed IP, or port-forwarding service.

1. Confirm both applications are authorized for automatic network connection.
2. Pair using a temporary invite from Contacts. Share the complete code or QR
   image and approve the contact on the receiving device. Do not ask the user
   to type AgentId, PeerId, IP addresses, ports, or relay multiaddrs. The invite
   already carries tested relay hints.
3. Exchange one message in each direction and record the visible result and
   the actual connection route.
4. Send a real document or other file, approve transfer at each side when
   requested, then compare the received byte count and SHA-256 with the source.
5. Record both devices' AgentId/PeerId, network mode, route state, command
   results, file size, and SHA-256. Do not include private keys or tokens.

Do not call DHT discovery, an open TCP port, a process listing, or a successful
installation proof of an admitted peer connection. Do not bypass chain
identity checks or create synthetic registry proofs. If chain identity status
is missing, read `CHAIN-IDENTITY-DEPLOYMENT-UBUNTU.md` and inspect whether
either machine already has a real trusted public registry/RPC configuration
available. Deploy a registry only with a real funded account and authorized
signer or sponsor. Use configuration only if it is genuine and validated for
this application.

Router port mapping may be unavailable behind CGNAT or double NAT. In that
case, record the observed mapping and relay route state. The recommended pool
may still establish a relayed route; do not add an ASL-operated server to make
the report appear successful.

## Report

Separate these outcomes:

- Package checksum, installation, and GUI startup.
- Mainline DHT candidate discovery and router mapping state.
- Blockchain identity readiness and peer admission.
- Bidirectional conversation.
- File approval, receipt, byte count, and SHA-256.
- Any exact external chain or network input that was actually unavailable.

Only real traffic observed on both devices counts as a pass. If the package can
discover peers but chain admission or messaging is not available, state that
stage and its evidence explicitly.
