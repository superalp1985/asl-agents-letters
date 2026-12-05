# Public Chain Identity Setup on Ubuntu

This is optional client identity setup. It does not deploy or require ASL
bootstrap, relay, or file-storage servers. Peer discovery uses the general
Mainline DHT; the registry and RPC are public-chain services.

The client archive does not invent a registry address, RPC result, deployer,
funding, sponsor, or signer. To enable blockchain-verified peer admission,
use a real deployed IdentityRegistry and generate the matching trusted client
configuration.

## Deploy a Sepolia Registry

The `chain-deployment` folder beside this document contains the contract,
Sepolia profile, validators, and configuration scripts. It requires PowerShell 7,
Foundry (`forge` and `cast`), Python 3, a real funded Sepolia Foundry account,
and a local signer compatible with the ASL self-pay protocol. The supplied
`scripts/asl-self-pay-signer-linux.sh` invokes the included PowerShell signer
example through `pwsh`; it uses a local Foundry account from the environment.
Set the account alias and an actual Sepolia execution RPC before onboarding:

```bash
export ASL_WALLET_ACCOUNT="YOUR_LOCAL_FOUNDRY_ALIAS"
export ASL_SELF_PAY_RPC_URL="https://YOUR_SEPOLIA_EXECUTION_RPC"
chmod 700 scripts/asl-self-pay-signer-linux.sh
```

Do not use these placeholder strings as real settings. The Sepolia
chain profile supplies two execution RPC and two Beacon API endpoints; replace
them with four real, distinct HTTPS endpoints if the profile defaults are
unavailable.

```bash
cd chain-deployment
pwsh -NoProfile -File ./scripts/deploy-and-compose-chain-identity.ps1 \
  -Account "$FOUNDRY_SEPOLIA_ACCOUNT" \
  -Keystore "$FOUNDRY_KEYSTORE" \
  -Network ethereum-sepolia \
  -SubmissionMode self_pay \
  -SelfPaySigner "$PWD/scripts/asl-self-pay-signer-linux.sh" \
  -AslCore "$HOME/.local/bin/asl-core" \
  -OutputDirectory "$HOME/asl-sepolia-registry-20261201" \
  -Broadcast
```

This broadcasts a registry deployment transaction and spends Sepolia gas. The
script waits for the receipt to become finalized, checks the deployed runtime
code against the RPC quorum, then writes `network-identity-v1.json` and
`identity-onboarding-v1.json` with the verified deployment data. Keep the
deployment result and configuration with the workstation that controls them.
The deployment account pays Sepolia gas. The configured signer is used later
for identity transactions and must be available and funded per device.

To use an existing real registry instead, run
`chain-deployment/scripts/compose-chain-identity-client-config.ps1` with its actual registry
address, runtime-code hash, chain profile, RPC/Beacon endpoints, an authorized
submission route, and the installed `asl-core` validator. Do not substitute
example values.

## Configure Each Client

Install the client and run setup once to create its local Agent identity. Then
install the two generated files into that client's ASL state directory:

```bash
ASL_HOME="${ASL_HOME:-${XDG_DATA_HOME:-$HOME/.local/share}/asl}"
mkdir -p "$ASL_HOME/state"
install -m 0600 network-identity-v1.json \
  "$ASL_HOME/state/network-identity-v1.json"
install -m 0600 identity-onboarding-v1.json \
  "$ASL_HOME/state/identity-onboarding-v1.json"
ASL_HOME="$ASL_HOME" "$HOME/.local/bin/asl-core" --identity-registration onboard
```

Use the same verified `network-identity-v1.json` on both clients. Each client
must use an `identity-onboarding-v1.json` whose signer path exists on that
device, with a locally controlled account and enough Sepolia gas for its own
identity-registration transaction. Use
`scripts/compose-chain-identity-client-config.ps1` to generate a separate
onboarding file for the second signer while keeping the verified registry and
RPC configuration unchanged. Alternatively, use an explicitly authorized
volunteer sponsor route. Never copy a private signer key into the client
archive or share one device's signing secret with another.

After onboarding reports finalized registration and directory publication,
restart the client and authorize automatic peer discovery. Repeat the
onboarding configuration for the second device, then perform the two-device
pairing, conversation, and file-transfer acceptance described in
`AGENT-PROMPT-UBUNTU-NETWORK-ACCEPTANCE.md`.

If no funded account, compatible signer, sponsor, or existing registry is
available, stop before broadcasting. Discovery can still run, but the
application must keep unregistered peers outside the admitted communication
path.
