# ASL External Deployment and Release Runbook

This runbook describes operator actions only. The repository change that added
these tools did not deploy a contract or service, sign a production artifact,
create a production key, or verify a public endpoint.

## Closure Status

Repository-side packaging, offline verification, install, upgrade, and
rollback flows are implemented at code/script level for this release plan;
this statement is not runtime test evidence. The following items
remain **external pending work** and must not be reported as implemented or
validated by repository changes:

| External prerequisite | Required evidence |
| --- | --- |
| Live identity-registry deployment | Reviewed transaction, final receipt, chain ID, deployed address, runtime-code hash, and finality record |
| Deployment funding or sponsor | Operator-approved account/sponsor policy and sufficient native gas asset |
| Optional community bootstrap/relay/blob storage | Needed only when operators choose to contribute these services; no ASL-operated fleet is required for client discovery or online transfers |
| Windows Authenticode | Production certificate access, approved HTTPS timestamp service, and valid signatures on every shipped EXE |
| Production Ed25519 release key | Externally provisioned private key, independent raw-public-key fingerprint channel, and signed artifacts |
| Linux real-host execution | Supported Linux hosts running the actual systemd install, upgrade, failed-upgrade recovery, rollback, and data-preservation checks |

No repository tool generates a production signing/deployment key, funds an
account, selects a production RPC, or invents bootstrap/relay addresses.

## One-Command Public Network Deployment

`scripts/deploy-asl-network.ps1` is an optional entry point for operators who
choose to deploy community `asl-infra` capacity alongside a registry. Client
discovery uses the general Mainline DHT and does not depend on these hosts.
When invoked, the script installs the verified `asl-infra` archive on the
operator-provided Ubuntu hosts, configures public listener addresses and
optional encrypted blob quotas, reads the PeerId reported by each live
service, probes TCP reachability between the nodes, prepares an optional
signed network seed set, deploys the registry on the selected supported chain, waits
for execution finality, cross-checks runtime code, and builds configured
Windows and Ubuntu clients from those exact seed and chain assets. It writes
an inventory containing paths and SHA-256 hashes for the Windows ZIP, Ubuntu
tar.gz, Ubuntu .deb, and all five runtime configuration files (signed seeds,
seed public-key pin, first-run network settings, chain identity, and onboarding).

The first-run node manifest has this shape. Each `operator_id` must represent
a genuinely independent operator, and each SSH host-key fingerprint must be
confirmed through the cloud console or another trusted channel. The sample
addresses are documentation-only and will be rejected by the validator:

```json
{
  "version": 1,
  "network_id": "asl-sepolia-v1",
  "nodes": [
    {
      "operator_id": "operator-one",
      "ssh_host": "198.51.100.10",
      "ssh_user": "ubuntu",
      "ssh_port": 22,
      "ssh_host_key_sha256": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      "external_ip": "198.51.100.10",
      "tcp_port": 4001,
      "quic_port": 4001,
      "byte_quota": 10737418240,
      "ttl_seconds": 604800
    },
    {
      "operator_id": "operator-two",
      "ssh_host": "203.0.113.20",
      "ssh_user": "ubuntu",
      "ssh_port": 22,
      "ssh_host_key_sha256": "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
      "external_ip": "203.0.113.20",
      "tcp_port": 4001,
      "quic_port": 4001,
      "byte_quota": 10737418240,
      "ttl_seconds": 604800
    }
  ]
}
```

Run it with an out-of-repository Ed25519 infra-release key, a separate seed
signing key, and an independent
`-ClientReleaseSigningKey '<external Ed25519 client-release key.pem>'` to sign
the Windows ZIP, Ubuntu tar.gz, and Ubuntu .deb and build their self-contained
platform Bootstrap executables. This key is required for the combined release
flow. Keep it separate from
SSH, infra-package, seed, and Foundry keys. The combined deployment requires a
clean checkout before any SSH or chain operation. It builds the Linux infra package in the selected WSL
distribution (default `ASL-Jammy`), signs it with the supplied local key, and
installs it. Standalone infra test builds may set `source_dirty=true` in
`BUILD-INFO.json`; those are not release inputs. A separately built signed
infra archive can be passed with `-InfraPackage` and its independently pinned
`-PinnedInfraReleaseKeySha256`.

```powershell
.\scripts\deploy-asl-network.ps1 `
  -NodeManifest '<operator-prepared-node-manifest.json>' `
  -SshPrivateKey '<private SSH key outside the repository>' `
  -InfraReleaseSigningKey '<external Ed25519 infra-release key>' `
  -SeedSigningKey '<external Ed25519 seed-signing key>' `
  -ClientReleaseSigningKey '<external Ed25519 client-release key>' `
  -Account '<Foundry account alias>' `
  -Keystore '<external Foundry keystore>' `
  -Network ethereum-sepolia `
  -SubmissionMode sponsor `
  -SponsorUrl '<operator-run HTTPS sponsor endpoint>' `
  -AslCore '<built asl-core executable>' `
  -OutputDirectory '<new output directory>' `
  -Broadcast
```

The Windows host and selected WSL distribution must have the respective client
build toolchains plus Python `PyInstaller` and `cryptography` available. The
combined deployment checks both toolchains and
requires a clean source checkout before it makes SSH or chain changes. To bundle
Ubuntu's APT dependency closure into the tar.gz, prepare it for the same Ubuntu
version and architecture, then add
`-LinuxAptDependenciesDirectory '<Ubuntu 22.04 x86_64 dependency bundle>'` to
the command above.

Without that option, the Ubuntu installer can fetch its declared dependencies
from APT. The completed output includes:

```text
client-packages/windows/asl-client-windows-x86_64.zip
client-packages/linux/asl-client-linux-x86_64-<version>.tar.gz
client-packages/linux/asl-client_<version>_amd64.deb
client-packages/bootstrap/windows/asl-bootstrap-windows-x86_64.exe
client-packages/bootstrap/linux/asl-bootstrap-linux-x86_64
client-packages.json
```

The package inventory records each artifact's SHA-256 and the hashes of every
network and chain configuration file embedded in it. Windows packages are
checked against the portable layout and inner hash list; the Linux archive,
Debian metadata, and both Linux SHA-256 sidecars are verified before the
deployment output is published. Each Bootstrap embeds only its platform's
client archive, signed receipt, and the pinned 32-byte Ed25519 key. At launch,
it validates the signed manifest and package bytes before invoking the existing
installer. The deployment summary records Bootstrap and bundle hashes. The
inventory also records Ed25519 detached signatures, public keys, checksums and
a shared raw-key SHA-256 fingerprint for all three packages.

Create the client key once outside the repository with OpenSSL 3:

```powershell
openssl genpkey -algorithm ED25519 -out 'C:\ASL\keys\asl-client-release.pem'
```

Protect and back up that key. Publish `client_release_key_sha256` through a
separate trusted channel; a public key delivered beside the package is not an
independent trust anchor.

On a fresh Windows launch, `Start-ASL.ps1` invokes the packaged `asl setup`
before it starts Core. On Ubuntu, `install.sh` runs the packaged setup when it
creates a fresh profile, and the systemd Core launcher repeats setup before
each service start. Setup imports the release network settings, signed seeds, chain
identity configuration and onboarding route only when the profile does not
already have local values. The first GUI authorization then starts discovery
and, when chain configuration is present, the configured identity-onboarding
flow. Peer pairing, group membership and file access remain separately
controlled.

The local self-signed infra key is suitable for this operator-controlled
deployment. The client key is an independent trust root and cannot replace
the infra key. Publish and independently pin both public-key fingerprints
before distribution.

To resume after a partial run, pass the preserved staging directory as
`-ResumeDirectory`; the runner checks that the node manifest, infra archive,
chain profile and pinned key still match before it reuses saved PeerIds or a
pending chain transaction.

For self-pay, replace `-SubmissionMode sponsor -SponsorUrl ...` with
`-SubmissionMode self_pay -SelfPaySigner '<client signer executable>'`.
The sponsor service is not hosted by this repository. The Ed25519 seed key,
infra package release key, Foundry transaction signer, and ASL Agent identity
keys have separate purposes and must not be interchanged.

If finality polling times out after Foundry broadcast, the staging directory
contains a deployment record. Resume the combined run with
`-ResumeDirectory '<preserved .asl-network-deploy-... directory>'`; it reuses
the pending transaction instead of deploying another registry. The lower-level
identity command accepts the corresponding pending record with `-ResumeFrom`.

The script checks each SSH Ed25519 host fingerprint against the manifest before
connecting, requires distinct operator IDs and public IPs, and refuses private
or documentation-only listener addresses. It adds host UFW rules only when
UFW is already active, and never enables UFW. It does not have credentials for
any cloud vendor API, so cloud security-group rules must already permit the
configured server TCP/UDP ports. Inter-node TCP probes must succeed before
seed signing; a failure preserves a resumable staging directory and reports
the exact next command. Normal desktop clients still require no public
inbound-port forwarding.

The generated output contains `infra/network-seeds.json`,
`infra/network-seeds.public-key.hex`, `infra/network-settings-v1.json`,
`chain/network-identity-v1.json`, `chain/identity-onboarding-v1.json`,
`client-packages/`, `client-packages.json`, and `deployment-summary.json`.
The client packagers are invoked automatically; operators no longer need to
manually move the seed and chain configuration files between packaging
commands. No production or test credential, host identity, PeerId,
transaction, or public IP is generated by the repository.

## Identity Registry

The reusable identity-only entry point supports the versioned profiles under
`specs/chain-profiles/`. The default is Sepolia so the first deployment uses
test ETH rather than Mainnet funds; select `-Network ethereum-mainnet` only
when a funded Mainnet deployment is intended. A custom chain can be supplied
through `-ChainProfile` after its trusted consensus profile has been reviewed.

```powershell
.\scripts\deploy-and-compose-chain-identity.ps1 `
  -Account '<locally configured Foundry account>' `
  -Keystore '<external Foundry keystore file>' `
  -Network ethereum-sepolia `
  -SubmissionMode sponsor `
  -SponsorUrl '<operator-run HTTPS sponsor endpoint>' `
  -AslCore '<built asl-core executable>' `
  -OutputDirectory '<new output directory>' `
  -Broadcast
```

`-Broadcast` is mandatory for a new deployment and may spend the account's
native gas asset. All execution providers are checked against the selected
profile before Foundry broadcasts. The script consumes Foundry's deployment
result, saves a resumable transaction record, waits for the receipt block to
be canonical and finalized on every execution provider, verifies identical
runtime code, and composes the client configuration from Beacon/RPC quorum.
After a timeout, pass the saved `<output>.pending.json` with `-ResumeFrom`;
the deployment transaction is not sent again. The script does not create,
unlock, fund, or store a deployment account.

`scripts/deploy-identity-registry.ps1` is dry-run by default: it does not add
Forge's `--broadcast` flag. The endpoint and account are explicit inputs; the
script contains no RPC endpoint, chain ID, or registry address.

```powershell
.\scripts\deploy-identity-registry.ps1 `
  -RpcUrl '<operator-provided RPC endpoint>' `
  -Account '<locally configured Foundry account>'
```

Review the dry-run output and the exact contract artifact before authorizing a
transaction. A real broadcast additionally requires `-Broadcast` and an
operator-supplied `-ExpectedChainId`; the script checks the endpoint's chain ID
before passing `--broadcast` to Forge. This action sends a transaction and may
spend the account's native gas asset. No script in this runbook funds an
account.

After deployment, verify the receipt's address and the independently reviewed
runtime-code hash against the intended chain:

```powershell
.\scripts\verify-identity-registry-deployment.ps1 `
  -RpcUrl '<operator-provided RPC endpoint>' `
  -RegistryAddress '<address from the deployment receipt>' `
  -ExpectedChainId <expected chain ID> `
  -ExpectedRuntimeCodeHash '<reviewed 32-byte runtime-code hash>'
```

The verifier is read-only. It checks the chain ID and runtime bytecode hash;
it does not establish finality, audit the contract, or prove the safety of the
RPC operator. The actual deployed address and runtime hash must be recorded in
the operator's deployment record, not guessed or added as a repository
default.

Compose the client configuration from that deployment and the operator's
complete network-identity/finality and onboarding templates:

```powershell
.\scripts\compose-identity-client-config.ps1 `
  -RpcUrl '<operator-provided RPC endpoint>' `
  -RegistryAddress '<address from the deployment receipt>' `
  -ExpectedChainId <operator-confirmed chain ID> `
  -ExpectedRuntimeCodeHash '<independently reviewed runtime-code hash>' `
  -NetworkIdentityTemplate '<operator network-identity/finality template.json>' `
  -IdentityOnboardingTemplate '<operator identity-onboarding template.json>' `
  -AslCore '<built asl-core executable>' `
  -OutputDirectory '<new output directory>'
```

The script calls the read-only deployment verifier, so the explicit RPC chain
ID and live registry runtime-code hash must match the supplied values. The
network identity template must contain the same `resolver.consensus.chain_id`;
the script fills `resolver.deployment.chain_id`, `address`, and
`runtime_code_hash` from the verified deployment while retaining the
operator-provided checkpoint, fork schedule, and HTTP endpoints. It copies the
onboarding template unchanged. It then runs
`asl-core --validate-network-configuration` on both generated files and only
publishes them when validation succeeds. `OutputDirectory` must not already
exist; the result contains `network-identity-v1.json` and
`identity-onboarding-v1.json`. No deployment, finality checkpoint, RPC, or
onboarding value is generated by the script.

The Mainnet-only commands below remain compatibility wrappers. The generic
composer uses the selected chain profile and accepts provider endpoint
overrides:

```powershell
.\scripts\compose-mainnet-identity-client-config.ps1 `
  -RegistryAddress '<address from the finalized deployment receipt>' `
  -ExpectedRuntimeCodeHash '<verified deployed runtime code hash>' `
  -IdentityOnboardingTemplate '<approved sponsor/self-pay policy.json>' `
  -AslCore '<built asl-core executable>' `
  -OutputDirectory '<new output directory>'
```

The profile files pin chain ID, consensus genesis, supported fork schedule,
and endpoint quorum. The generator rejects provider genesis or fork mismatches,
unknown active forks, wrong execution chain IDs, stale checkpoints, and
providers that do not agree the selected older finalized checkpoint is
canonical and finalized. The resulting checkpoint is a trust anchor:
distribute the generated files only inside the release package authenticated
by the ASL release-signing key. Runtime peers cannot replace it.

The script requires PowerShell 7 and the Foundry `cast` command used by the
deployment verifier. A local syntax self-check, without contacting a chain,
is:

```powershell
$tokens = $null
$errors = $null
[System.Management.Automation.Language.Parser]::ParseFile(
  (Resolve-Path .\scripts\compose-identity-client-config.ps1),
  [ref]$tokens,
  [ref]$errors
) | Out-Null
if ($errors.Count -gt 0) { throw ($errors | Out-String) }
```

## Signed Network Seeds

The application reads `assets/network-seeds.json` beside its binaries. Its V1
envelope is `{ "payload": ..., "signature": ... }`; the Ed25519 signature
covers the compact UTF-8 JSON serialization of the payload in the Rust struct
field order. This is the existing runtime contract, not a new signing format.
Runtime settings must independently pin both `network_seed_public_key` as 32
raw-key bytes in hex and the matching `network_seed_network_id`.

Prepare a payload only when publishing optional community seed entries. It
must contain V1 fields `version`, `network_id`, `generated_at_ms`,
`expires_at_ms`, and `nodes`; each node contains `operator_id`, `peer_id`,
`multiaddrs`, and `roles`. The entries may describe bootstrap, relay, or
storage roles; none of these roles is required for clients to join the public
network. Storage entries also carry the relay role because the encrypted blob
protocol is served by `asl-infra`. Do not publish
documentation, placeholder, private, or unverified endpoints as production
seeds. The signer checks the shape, bounds, unique operators/peers, bootstrap
relay and storage roles, peer-ID suffix binding, and current validity interval. The application
still performs its own full multiaddr, address-policy, signature, expiry, and
peer binding checks; signing does not prove an endpoint is reachable.

To enable client-encrypted blob storage on an `asl-infra` node, include its
disk quota and retention period in `infra.toml`:

```toml
[blob_store]
byte_quota = 10737418240
ttl_seconds = 604800
```

The service stores only client-encrypted manifest and data chunks. The offer
carries the content key and nonce prefix inside the MLS-encrypted group
application; the DHT contains only provider records. A sender reports a file
as offline-available only after at least one configured storage node
acknowledges every encrypted chunk. The sender attempts every configured
storage provider and advertises only providers that acknowledged the complete
manifest and data set. The recipient retries those replicas in order, still
using its normal inbox grant and download approval, then verifies AEAD,
manifest/content ID, chunk hashes, and the complete file hash.

Provision a dedicated Ed25519 release key through the operator's approved
secret-management process. Keep the private key outside the repository and
restrict its filesystem permissions. The tooling never generates keys:

```text
python3 scripts/network-seeds.py sign \
  --payload <operator-prepared-payload.json> \
  --private-key <external-release-key.pem> \
  --output <release-staging>/network-seeds.json \
  --public-key-output <release-staging>/network-seeds.public-key.hex

python3 scripts/network-seeds.py verify \
  --seeds <release-staging>/network-seeds.json \
  --public-key-file <release-staging>/network-seeds.public-key.hex \
  --network-id <expected-network-id>
```

The signer refuses repository-resident keys and outputs, overwrites, malformed
or stale seed payloads, and non-Ed25519 PEM keys. The printed SHA-256 is over
the raw public key. Authenticate that fingerprint independently before
pinning it. Signed seeds are optional in Windows and Linux packages. On a new
profile, `asl setup` installs packaged network settings and any supplied seeds
without replacing user network settings. A package intended for
blockchain-verified communication also needs operator-provided
`network-identity-v1.json` and `identity-onboarding-v1.json` files for the
deployed registry, trusted checkpoint/RPC services, and authorized submission
route. The Rust Core validator checks these configs during package creation.
They are covered by the signed release manifest and imported only when the
profile does not already contain local configuration. The package does not
invent registry deployment or sponsor values. The selected chain profile
provides the Beacon and execution endpoint quorum defaults. The generic
composer validates the chain ID, genesis, fork schedule and shared finalized
checkpoint; users do not enter those trust fields. Supply all inputs to a
Windows release with
`-NetworkSeeds`, `-NetworkSeedPublicKey`, and `-NetworkSeedNetworkId`; the
packager also requires `-NetworkIdentityConfiguration` and
`-IdentityOnboardingConfiguration`; it verifies seed addresses using the
same Rust Multiaddr parser as the runtime, verifies both chain configs, and
includes all network assets in the ZIP hash list. Linux uses the
corresponding `--network-seeds`, `--network-seed-public-key`,
`--network-seed-network-id`, `--network-identity-config`, and
`--identity-onboarding-config` options. A signature does not prove reachability;
test real endpoints independently before release.

## Offline Release Verification

Linux packaging already has an offline mode when its Cargo cache is complete:

```bash
ASL_CARGO_OFFLINE=1 ./scripts/package-linux-infra.sh <release-staging>
./scripts/sign-release-artifact.sh \
  <external-release-key.pem> \
  <release-staging>/<linux-artifact.tar.gz> \
  ASL-LINUX-INFRA-RELEASE-v1 \
  <release-staging>
```

The signer refuses to overwrite existing sidecars and prints the SHA-256
fingerprint of the raw public key. Share that fingerprint through a channel
independent of the artifact, then verify without network access:

```bash
bash packaging/linux/verify-offline-release.sh \
  <linux-artifact.tar.gz> \
  <linux-artifact.tar.gz.sig> \
  <linux-artifact.tar.gz.release-key.pem> \
  <linux-artifact.tar.gz.sha256> \
  <independently-pinned-public-key-sha256>
```

Verification checks the external checksum, Ed25519 signature and key
fingerprint, then inspects the tar contents and every package-internal
SHA-256 entry. The archive inspector rejects path traversal, links, unexpected
files, duplicate entries, oversized archives, and invalid build/SBOM metadata.
Use the matching detached signature and pinned key; a checksum alone is not
publisher authentication.

For Windows, build with `-Offline`, sign the package manifest with the
dedicated release key, and supply the previous trusted Core to the signer.
The standalone verifier uses that trusted Core plus the independently pinned
raw-key fingerprint:

```powershell
.\scripts\package-windows.ps1 `
  -Offline `
  -OutputZip '<release ZIP>' `
  -AuthenticodeThumbprint '<certificate thumbprint>' `
  -SignToolPath '<signtool.exe>' `
  -TimestampUrl '<operator-approved HTTPS timestamp service>'
.\scripts\sign-windows-package.ps1 `
  -Package '<release ZIP>' `
  -Version '<release version>' `
  -ReleasePrivateKey '<external-release-key.pem>' `
  -VerifierCore '<previous-trusted-release>\asl-core.exe>'
.\scripts\verify-windows-release.ps1 `
  -Package '<release ZIP>' `
  -Manifest '<release manifest>' `
  -Signature '<manifest signature>' `
  -PublicKeyRaw '<32-byte raw public key>' `
  -TrustedKeySha256 '<independently-pinned raw-key SHA-256>' `
  -VerifierCore '<previous-trusted-release>\asl-core.exe' `
  -RequireAuthenticode `
  -ScratchRoot '<local verification scratch directory>'
```

For an official package, also pass the operator-selected certificate,
`signtool.exe`, and an approved HTTPS timestamp endpoint. These are external
inputs; the packager has no built-in certificate, key, or timestamp service.

When a trusted portable installation already contains the pinned raw key and
bootstrap Core, `-TrustedInstallRoot '<protected install root>'` can replace
the explicit `-PublicKeyRaw` and `-VerifierCore` arguments. The verifier also
uses the current trusted source layout verifier when available, then checks
the ZIP's canonical relative member list and every `SHA256SUMS.txt` entry plus
the SBOM contract while keeping the package file open. Optional
Authenticode checking uses the verifier host's local certificate and
revocation state; preserve its result as separate external evidence.

Official Windows packages additionally require valid Authenticode signatures
on every executable before ZIP creation. Offline verification cannot replace
independent key authentication, source review, reproducibility checks, or the
release acceptance matrix.

## Linux systemd Install, Upgrade, and Rollback

Verify the signed archive before first extraction or installation. The package
installer checks its internal `SHA256SUMS`, preserves existing config/state
files, and refuses to overwrite an existing service, launcher, or deployment
tool directory. It installs binaries in root-owned, versioned release
directories. systemd continues to execute the stable launcher path, which
resolves through an atomically replaced `current` symlink.

An upgrade re-verifies the detached signature and independently pinned key
fingerprint before safe extraction. It stages a new versioned binary, retains
the previous release, switches the pointer atomically, and restarts the
service only if it was active. A failed restart restores the prior pointer and
attempts to restart the old binary. Config, identity, and state directories
are not replaced or rolled back. The readiness check is systemd's active
state, not a public-network reachability check.

Custom install, config, state, release, tools, and systemd roots are resolved
at first installation and persisted in root-owned `install-layout.conf` next
to the installed release tools. Later upgrade and rollback commands reload
that file, so operators do not have to reconstruct environment overrides.

```bash
sudo /usr/local/libexec/asl-infra/upgrade.sh \
  <linux-artifact.tar.gz> \
  <linux-artifact.tar.gz.sig> \
  <linux-artifact.tar.gz.release-key.pem> \
  <linux-artifact.tar.gz.sha256> \
  <independently-pinned-public-key-sha256>

sudo /usr/local/libexec/asl-infra/rollback.sh
```

Rollback swaps the current and previous binary pointers and restarts the
service only when it was active. It deliberately does not restore config,
identity, or application state. Check release compatibility before rollback;
if a release changed persistent state incompatibly, stop and follow that
release's recovery instructions. Old version directories are retained for
operator-managed cleanup.

## Remaining External Evidence

No deployed registry address, chain transaction, funding/sponsor result,
production RPC approval, Authenticode result, production Ed25519 signature,
signed production seed set, publicly reachable bootstrap/relay, Linux systemd
run, cross-host failover, independent contract audit, or 72-hour network
result is established by these scripts or this runbook. These require
operator-controlled infrastructure and separate recorded evidence.
