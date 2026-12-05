#![cfg(windows)]

use std::{fs, path::Path, process::Command};

use ed25519_dalek::Signer;
use k256::ecdsa::SigningKey;
use serde::Serialize;
use serde_json::Value;
use sha3::{Digest, Keccak256};
use tempfile::TempDir;

use asl_app::{
    chain::{
        ChainEndpointV1, ChainHttpConfigV1, CheckpointV1, ConsensusConfigV1,
        DurableResolverConfigV1, ForkV1, ForksV1, RegistryDeploymentV1,
    },
    identity_onboarding::{
        IdentityOnboardingConfigV1, SponsorEndpointV1, SubmissionConfigV1, SubmissionModeV1,
    },
    network_identity::NetworkIdentityConfigurationV1,
};

#[derive(Serialize)]
struct SeedNodeFixture {
    operator_id: String,
    peer_id: String,
    multiaddrs: Vec<String>,
    roles: Vec<String>,
}

#[derive(Serialize)]
struct SeedPayloadFixture {
    version: u16,
    network_id: String,
    generated_at_ms: u64,
    expires_at_ms: u64,
    nodes: Vec<SeedNodeFixture>,
}

#[derive(Serialize)]
struct SeedEnvelopeFixture {
    payload: SeedPayloadFixture,
    signature: String,
}

struct PackageFixture {
    _root: TempDir,
    install: std::path::PathBuf,
    local_app_data: std::path::PathBuf,
}

impl PackageFixture {
    fn new() -> Self {
        let root = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
        let install = root.path().join("ASL install with spaces");
        let local_app_data = root.path().join("Local App Data With Spaces");
        fs::create_dir(&install).unwrap();
        fs::create_dir(&local_app_data).unwrap();
        for (source, name) in [
            (env!("CARGO_BIN_EXE_asl"), "asl.exe"),
            (env!("CARGO_BIN_EXE_asl-core"), "asl-core.exe"),
        ] {
            fs::copy(source, install.join(name)).unwrap();
        }
        Self {
            _root: root,
            install,
            local_app_data,
        }
    }

    fn install_signed_network_assets(&self) {
        let assets = self.install.join("assets");
        fs::create_dir_all(&assets).unwrap();
        let signer = ed25519_dalek::SigningKey::from_bytes(&[0x47; 32]);
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let nodes = (0..2)
            .map(|index| {
                let peer = libp2p_identity::Keypair::generate_ed25519()
                    .public()
                    .to_peer_id();
                SeedNodeFixture {
                    operator_id: format!("operator-{index}"),
                    peer_id: peer.to_string(),
                    multiaddrs: vec![format!(
                        "/ip4/{}/tcp/{}/p2p/{peer}",
                        if index == 0 { "8.8.8.8" } else { "1.1.1.1" },
                        40_001 + index
                    )],
                    roles: vec!["bootstrap".into(), "relay".into(), "storage".into()],
                }
            })
            .collect();
        let payload = SeedPayloadFixture {
            version: 1,
            network_id: "asl-package-fixture".into(),
            generated_at_ms: now_ms.saturating_sub(1_000),
            expires_at_ms: now_ms + 60_000,
            nodes,
        };
        let signature = signer.sign(&serde_json::to_vec(&payload).unwrap());
        let envelope = SeedEnvelopeFixture {
            payload,
            signature: alloy_primitives::hex::encode(signature.to_bytes()),
        };
        let public_key = alloy_primitives::hex::encode(signer.verifying_key().to_bytes());
        fs::write(
            assets.join("network-seeds.json"),
            serde_json::to_vec(&envelope).unwrap(),
        )
        .unwrap();
        fs::write(
            assets.join("network-seeds.public-key.hex"),
            format!("{public_key}\n"),
        )
        .unwrap();
        let settings = asl_app::network_settings::NetworkSettingsV1 {
            address_scope: asl_app::network_settings::NetworkAddressScopeV1::Hybrid,
            network_seed_public_key: Some(public_key),
            network_seed_network_id: Some("asl-package-fixture".into()),
            loopback_groups: true,
            ..Default::default()
        };
        fs::write(
            assets.join("network-settings-v1.json"),
            serde_json::to_vec(&settings).unwrap(),
        )
        .unwrap();

        let endpoint = ChainEndpointV1 {
            url: "https://example.invalid".into(),
            allow_loopback_http: false,
        };
        let fork = ForkV1 {
            epoch: 0,
            version: [0; 4],
        };
        let network_identity = NetworkIdentityConfigurationV1 {
            version: 1,
            resolver: DurableResolverConfigV1 {
                deployment: RegistryDeploymentV1 {
                    version: 1,
                    chain_id: 7,
                    address: [4; 20],
                    runtime_code_hash: [5; 32],
                },
                max_cache_age_secs: 600,
                cache_capacity: 8,
                consensus: ConsensusConfigV1 {
                    version: 1,
                    chain_id: 7,
                    genesis_time_secs: now_ms / 1_000 - 1_200,
                    genesis_validators_root: [1; 32],
                    seconds_per_slot: 12,
                    forks: ForksV1 {
                        genesis: fork,
                        altair: fork,
                        bellatrix: fork,
                        capella: fork,
                        deneb: fork,
                        electra: fork,
                        fulu: fork,
                        gloas: fork,
                    },
                    checkpoint: CheckpointV1 {
                        beacon_root: [3; 32],
                        slot: 10,
                    },
                    max_checkpoint_age_secs: 3_600,
                    max_finality_age_secs: 600,
                },
            },
            http: ChainHttpConfigV1 {
                version: 1,
                beacon_endpoints: vec![endpoint.clone()],
                execution_endpoints: vec![endpoint],
                request_timeout_ms: 100,
                max_committee_updates: 1,
                max_sync_requests: 2,
            },
        };
        fs::write(
            assets.join("network-identity-v1.json"),
            serde_json::to_vec(&network_identity).unwrap(),
        )
        .unwrap();
        let onboarding = IdentityOnboardingConfigV1 {
            version: 1,
            submission: SubmissionConfigV1 {
                mode: SubmissionModeV1::Sponsor,
                sponsors: vec![SponsorEndpointV1 {
                    url: "https://sponsor.example.invalid/submit".into(),
                    allow_loopback_http: false,
                }],
                self_pay: None,
            },
            finality_timeout_seconds: 60,
            finality_poll_seconds: 1,
            publication_timeout_seconds: 30,
        };
        fs::write(
            assets.join("identity-onboarding-v1.json"),
            serde_json::to_vec(&onboarding).unwrap(),
        )
        .unwrap();
    }

    fn setup(&self, args: &[&str]) -> std::process::Output {
        Command::new(self.install.join("asl.exe"))
            .args(["setup"])
            .args(args)
            .arg("--json")
            .env("LOCALAPPDATA", &self.local_app_data)
            .env_remove("ASL_HOME")
            .env_remove("ASL_MCP_KEY")
            .env_remove("ASL_MCP_SCOPE")
            .env_remove("ASL_MCP_AGENT_PUSH")
            .output()
            .unwrap()
    }

    fn initialize_core(&self, profile: &Path) -> std::process::Output {
        Command::new(self.install.join("asl-core.exe"))
            .args(["--initialize-profile", "--json"])
            .env("ASL_HOME", profile)
            .output()
            .unwrap()
    }

    fn core(&self) -> std::path::PathBuf {
        self.install.join("asl-core.exe")
    }

    fn migrate_legacy_seed(&self, profile: &Path, agent_id: &str) -> std::process::Output {
        Command::new(self.install.join("asl-core.exe"))
            .args(["--migration", "import-legacy-root", agent_id, "--json"])
            .env("ASL_HOME", profile)
            .output()
            .unwrap()
    }
}

fn assert_success(output: &std::process::Output) {
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn agent_id_from_root_seed(seed: &[u8; 32]) -> String {
    let key = SigningKey::from_slice(seed).unwrap();
    let digest = Keccak256::digest(&key.verifying_key().to_sec1_point(false).as_bytes()[1..]);
    let address = &digest[12..];
    let mut preimage = b"ASL-Agent-v1".to_vec();
    preimage.extend_from_slice(address);
    bs58::encode(Keccak256::digest(preimage)).into_string()
}

#[test]
fn core_owns_first_identity_creation_and_setup_only_returns_its_report() {
    let package = PackageFixture::new();
    let profile = package.local_app_data.join("ASL").join("profile");

    let first = package.setup(&[]);
    assert_success(&first);
    let first: Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(first["status"], "local_identity_ready");
    assert_eq!(first["network_status"], "not_evaluated");
    assert_eq!(first["ready_to_start"], true);
    assert_eq!(first["network_identity"], "missing");
    assert_eq!(first["identity_onboarding"], "missing");
    assert!(
        first["external_prerequisites"]
            .as_array()
            .unwrap()
            .iter()
            .all(|prerequisite| !matches!(
                prerequisite["name"].as_str(),
                Some(
                    "identity_registry_deployment"
                        | "chain_rpc_availability"
                        | "identity_submission_route"
                        | "sponsor_service_availability"
                        | "self_pay_signer_and_funding"
                        | "device_directory_publication"
                )
            ))
    );
    assert_eq!(
        Path::new(first["data_directory"].as_str().unwrap())
            .canonicalize()
            .unwrap(),
        profile.canonicalize().unwrap()
    );
    assert_eq!(
        bs58::decode(first["agent_id"].as_str().unwrap())
            .into_vec()
            .unwrap()
            .len(),
        32
    );
    let peer_id: libp2p_identity::PeerId = first["peer_id"].as_str().unwrap().parse().unwrap();
    assert_eq!(peer_id.to_string(), first["peer_id"].as_str().unwrap());
    assert_eq!(first["schema_version"].as_u64(), Some(54));
    assert!(profile.join("identity/agent-root.dpapi").is_file());
    assert!(profile.join("identity/device-key.dpapi").is_file());
    assert!(profile.join("identity/device-directory.cbor").is_file());
    assert!(profile.join("state/asl.sqlite3").is_file());
    let directory = asl_types::record::decode_record(
        &fs::read(profile.join("identity/device-directory.cbor")).unwrap(),
    )
    .unwrap();
    let asl_types::record::RecordPayload::DeviceDirectory(directory) =
        directory.record.payload
    else {
        panic!("initial identity record must be a device directory");
    };
    assert_eq!(
        bs58::encode(directory.agent_id.as_bytes()).into_string(),
        first["agent_id"]
    );
    assert_eq!(directory.registry_sequence, 0);

    let root_before = fs::read(profile.join("identity/agent-root.dpapi")).unwrap();
    let device_before = fs::read(profile.join("identity/device-key.dpapi")).unwrap();
    let second = package.setup(&[]);
    assert_success(&second);
    let second: Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(second["agent_id"], first["agent_id"]);
    assert_eq!(second["peer_id"], first["peer_id"]);
    assert_eq!(
        fs::read(profile.join("identity/agent-root.dpapi")).unwrap(),
        root_before
    );
    assert_eq!(
        fs::read(profile.join("identity/device-key.dpapi")).unwrap(),
        device_before
    );
}

#[test]
fn setup_imports_packaged_network_and_chain_configuration_for_a_new_profile() {
    let package = PackageFixture::new();
    package.install_signed_network_assets();
    let profile = package.local_app_data.join("Packaged network profile");

    let output = package.setup(&["--data-directory", profile.to_str().unwrap()]);

    assert_success(&output);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["network_settings"], "configured");
    assert_eq!(report["network_identity"], "configured");
    assert_eq!(report["identity_onboarding"], "configured");
    assert_eq!(report["network_seeds"]["state"], "signed_seeds_verified");
    assert_eq!(
        report["network_seeds"]["verified"]["accepted_address_count"],
        2
    );
    assert!(profile.join("state/network-settings-v1.json").is_file());
    assert!(profile.join("state/network-seeds.json").is_file());
    assert!(profile.join("state/network-identity-v1.json").is_file());
    assert!(profile.join("state/identity-onboarding-v1.json").is_file());
    let first_seed_file = fs::read(profile.join("state/network-seeds.json")).unwrap();
    let network_identity_path = profile.join("state/network-identity-v1.json");
    let mut user_network_identity = NetworkIdentityConfigurationV1::load(&network_identity_path)
        .unwrap()
        .unwrap();
    user_network_identity.resolver.deployment.chain_id = 8;
    user_network_identity.resolver.consensus.chain_id = 8;
    let user_network_identity_bytes = serde_json::to_vec(&user_network_identity).unwrap();
    fs::write(&network_identity_path, &user_network_identity_bytes).unwrap();

    package.install_signed_network_assets();
    let refreshed = package.setup(&["--data-directory", profile.to_str().unwrap()]);
    assert_success(&refreshed);
    assert_ne!(
        fs::read(profile.join("state/network-seeds.json")).unwrap(),
        first_seed_file
    );
    assert_eq!(
        fs::read(network_identity_path).unwrap(),
        user_network_identity_bytes
    );
}

#[test]
fn explicit_profile_overrides_os_default_and_relative_path_is_rejected() {
    let package = PackageFixture::new();
    let selected = package.local_app_data.join("Selected Data With Spaces");
    fs::create_dir(&selected).unwrap();

    let result = package.setup(&["--data-directory", selected.to_str().unwrap()]);
    assert_success(&result);
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(
        Path::new(report["data_directory"].as_str().unwrap())
            .canonicalize()
            .unwrap(),
        selected.canonicalize().unwrap()
    );
    assert!(!package.local_app_data.join("ASL/profile").exists());

    let invalid = package.setup(&["--data-directory", "relative-profile"]);
    assert!(!invalid.status.success());
    assert!(!package.local_app_data.join("ASL/profile").exists());
}

#[test]
fn setup_does_not_create_a_profile_when_the_core_initializer_is_missing() {
    let package = PackageFixture::new();
    let profile = package.local_app_data.join("No Core profile");
    fs::remove_file(package.core()).unwrap();

    let result = package.setup(&["--data-directory", profile.to_str().unwrap()]);
    assert!(!result.status.success());
    assert!(!profile.exists());
}

#[test]
fn corrupt_existing_identity_is_not_replaced_by_setup() {
    let package = PackageFixture::new();
    let profile = package.local_app_data.join("Existing profile");
    assert_success(&package.initialize_core(&profile));
    let root_key = profile.join("identity/agent-root.dpapi");
    let mut corrupt = fs::read(&root_key).unwrap();
    corrupt[0] ^= 0x80;
    fs::write(&root_key, &corrupt).unwrap();

    let result = package.setup(&["--data-directory", profile.to_str().unwrap()]);
    assert!(!result.status.success());
    assert_eq!(fs::read(root_key).unwrap(), corrupt);
}

#[test]
fn ordinary_core_initialization_does_not_probe_or_consume_legacy_root_seed() {
    let package = PackageFixture::new();
    let profile = package.local_app_data.join("Legacy profile");
    let legacy_directory = profile.join("agent");
    fs::create_dir_all(&legacy_directory).unwrap();
    let seed_path = legacy_directory.join("root.seed");
    let seed = [0x5a; 32];
    fs::write(&seed_path, seed).unwrap();
    let legacy_agent_id = agent_id_from_root_seed(&seed);

    let result = package.initialize_core(&profile);
    assert_success(&result);
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    let active = asl_app::identity::AgentIdentity::load_protected(
        &profile.join("identity/agent-root.dpapi"),
    )
    .unwrap();
    assert_eq!(
        report["agent_id"],
        bs58::encode(active.agent_id().as_bytes()).into_string()
    );
    assert_ne!(report["agent_id"], legacy_agent_id);
    assert_eq!(fs::read(seed_path).unwrap(), seed);
}

#[test]
fn legacy_seed_migration_requires_expected_agent_id_and_retires_only_that_seed() {
    let package = PackageFixture::new();
    let profile = package.local_app_data.join("Explicit legacy migration");
    let legacy_directory = profile.join("agent");
    fs::create_dir_all(&legacy_directory).unwrap();
    let seed_path = legacy_directory.join("root.seed");
    let seed = [0x24; 32];
    fs::write(&seed_path, seed).unwrap();
    let expected = agent_id_from_root_seed(&seed);

    let mismatch = package.migrate_legacy_seed(&profile, "11111111111111111111111111111111");
    assert!(!mismatch.status.success());
    assert_eq!(fs::read(seed_path).unwrap(), seed);
    assert!(!profile.join("identity/agent-root.dpapi").exists());

    let imported = package.migrate_legacy_seed(&profile, &expected);
    assert_success(&imported);
    let report: Value = serde_json::from_slice(&imported.stdout).unwrap();
    assert_eq!(report["agent_id"], expected);
    assert_eq!(
        report["network_status"],
        "local_identity_ready_pending_registration"
    );
    assert!(!profile.join("agent/root.seed").exists());
    assert!(profile.join("identity/device-key.dpapi").is_file());

    let active_before = fs::read(profile.join("identity/agent-root.dpapi")).unwrap();
    fs::write(profile.join("agent/root.seed"), [0x25; 32]).unwrap();
    let replacement = package.migrate_legacy_seed(&profile, &expected);
    assert!(!replacement.status.success());
    assert_eq!(
        fs::read(profile.join("agent/root.seed")).unwrap(),
        [0x25; 32]
    );
    assert_eq!(
        fs::read(profile.join("identity/agent-root.dpapi")).unwrap(),
        active_before
    );
}

#[test]
fn legacy_seed_retirement_waits_until_device_creation_can_complete() {
    let package = PackageFixture::new();
    let profile = package.local_app_data.join("Interrupted legacy migration");
    let legacy_directory = profile.join("agent");
    fs::create_dir_all(&legacy_directory).unwrap();
    let seed_path = legacy_directory.join("root.seed");
    let seed = [0x2a; 32];
    fs::write(&seed_path, seed).unwrap();
    let expected = agent_id_from_root_seed(&seed);
    fs::create_dir_all(profile.join("identity/device-key.dpapi")).unwrap();

    let interrupted = package.migrate_legacy_seed(&profile, &expected);
    assert!(!interrupted.status.success());
    assert_eq!(fs::read(&seed_path).unwrap(), seed);
    let imported = asl_app::identity::AgentIdentity::load_protected(
        &profile.join("identity/agent-root.dpapi"),
    )
    .unwrap();
    assert_eq!(
        bs58::encode(imported.agent_id().as_bytes()).into_string(),
        expected
    );

    fs::remove_dir(profile.join("identity/device-key.dpapi")).unwrap();
    let resumed = package.migrate_legacy_seed(&profile, &expected);
    assert_success(&resumed);
    assert!(!seed_path.exists());
    assert!(profile.join("identity/device-key.dpapi").is_file());
}

#[test]
fn legacy_seed_migration_resumes_after_atomic_retirement_rename() {
    let package = PackageFixture::new();
    let profile = package.local_app_data.join("Retiring legacy migration");
    let legacy_directory = profile.join("agent");
    fs::create_dir_all(&legacy_directory).unwrap();
    let retiring_path = legacy_directory.join("root.seed.retiring");
    let seed = [0x37; 32];
    fs::write(&retiring_path, seed).unwrap();
    let expected = agent_id_from_root_seed(&seed);

    let resumed = package.migrate_legacy_seed(&profile, &expected);

    assert_success(&resumed);
    assert!(!retiring_path.exists());
    let identity = asl_app::identity::AgentIdentity::load_protected(
        &profile.join("identity/agent-root.dpapi"),
    )
    .unwrap();
    assert_eq!(
        bs58::encode(identity.agent_id().as_bytes()).into_string(),
        expected
    );
}

#[test]
fn legacy_seed_migration_rejects_ambiguous_original_and_retiring_files() {
    let package = PackageFixture::new();
    let profile = package.local_app_data.join("Ambiguous legacy migration");
    let legacy_directory = profile.join("agent");
    fs::create_dir_all(&legacy_directory).unwrap();
    let original_path = legacy_directory.join("root.seed");
    let retiring_path = legacy_directory.join("root.seed.retiring");
    let original = [0x41; 32];
    let retiring = [0x42; 32];
    fs::write(&original_path, original).unwrap();
    fs::write(&retiring_path, retiring).unwrap();
    let expected = agent_id_from_root_seed(&original);

    let result = package.migrate_legacy_seed(&profile, &expected);

    assert!(!result.status.success());
    assert_eq!(fs::read(original_path).unwrap(), original);
    assert_eq!(fs::read(retiring_path).unwrap(), retiring);
    assert!(!profile.join("identity/agent-root.dpapi").exists());
}
