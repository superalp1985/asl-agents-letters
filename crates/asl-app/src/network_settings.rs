use std::{
    fs::{self, File},
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
};

use asl_net::address_policy::AddressPolicy;
use asl_net::relay::{MAX_RELAY_ENDPOINT_BYTES, relay_endpoint_config};
use asl_net::transport::{TraversalConfig, parse_bootstrap_multiaddr};
use asl_types::error::AslError;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

const MAX_NETWORK_SETTINGS_BYTES: u64 = 16_384;
const MAX_BOOTSTRAP_ADDRESSES: usize = 32;
const MAX_BOOTSTRAP_NODES: usize = 32;
const MAX_BOOTSTRAP_ADDRESSES_PER_NODE: usize = 8;
const MAX_DISCONNECTED_PEERS: usize = 128;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct SignedNetworkSeedsStatusV1 {
    pub version: u16,
    pub network_id: String,
    pub generated_at_ms: u64,
    pub expires_at_ms: u64,
    pub node_count: usize,
    pub accepted_address_count: usize,
}

struct VerifiedNetworkSeedsV1 {
    status: SignedNetworkSeedsStatusV1,
    addresses: Vec<String>,
    relay_addresses: Vec<String>,
    storage_addresses: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkAddressScopeV1 {
    LoopbackOnly,
    LanOnly,
    InternetOnly,
    Hybrid,
    RelayOnly,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkTraversalSettingsV1 {
    pub connection_timeout_ms: u64,
    pub idle_connection_timeout_ms: u64,
    pub hole_punch_timeout_ms: u64,
    pub identify_interval_ms: u64,
    pub autonat_boot_delay_ms: u64,
    pub autonat_retry_interval_ms: u64,
    pub autonat_refresh_interval_ms: u64,
    pub autonat_request_timeout_ms: u64,
    pub relay_retry_base_ms: u64,
    pub relay_retry_max_ms: u64,
    pub max_relay_endpoints: u16,
    pub max_relay_routes_per_dial: u16,
    pub max_pending_routes: u16,
    pub max_relay_reservation_retries: u16,
    pub autonat_max_peer_addresses: u16,
    pub autonat_confidence_max: u8,
}

impl NetworkTraversalSettingsV1 {
    pub(crate) fn transport_config(self) -> Result<TraversalConfig, AslError> {
        TraversalConfig {
            connection_timeout_ms: self.connection_timeout_ms,
            idle_connection_timeout_ms: self.idle_connection_timeout_ms,
            hole_punch_timeout_ms: self.hole_punch_timeout_ms,
            identify_interval_ms: self.identify_interval_ms,
            autonat_boot_delay_ms: self.autonat_boot_delay_ms,
            autonat_retry_interval_ms: self.autonat_retry_interval_ms,
            autonat_refresh_interval_ms: self.autonat_refresh_interval_ms,
            autonat_request_timeout_ms: self.autonat_request_timeout_ms,
            relay_retry_base_ms: self.relay_retry_base_ms,
            relay_retry_max_ms: self.relay_retry_max_ms,
            max_relay_endpoints: self.max_relay_endpoints,
            max_relay_routes_per_dial: self.max_relay_routes_per_dial,
            max_pending_routes: self.max_pending_routes,
            max_relay_reservation_retries: self.max_relay_reservation_retries,
            autonat_max_peer_addresses: self.autonat_max_peer_addresses,
            autonat_confidence_max: self.autonat_confidence_max,
        }
        .validate()
        .map_err(|_| AslError::InvalidIdentity)
    }
}

impl Default for NetworkTraversalSettingsV1 {
    fn default() -> Self {
        let config = TraversalConfig::default();
        Self {
            connection_timeout_ms: config.connection_timeout_ms,
            idle_connection_timeout_ms: config.idle_connection_timeout_ms,
            hole_punch_timeout_ms: config.hole_punch_timeout_ms,
            identify_interval_ms: config.identify_interval_ms,
            autonat_boot_delay_ms: config.autonat_boot_delay_ms,
            autonat_retry_interval_ms: config.autonat_retry_interval_ms,
            autonat_refresh_interval_ms: config.autonat_refresh_interval_ms,
            autonat_request_timeout_ms: config.autonat_request_timeout_ms,
            relay_retry_base_ms: config.relay_retry_base_ms,
            relay_retry_max_ms: config.relay_retry_max_ms,
            max_relay_endpoints: config.max_relay_endpoints,
            max_relay_routes_per_dial: config.max_relay_routes_per_dial,
            max_pending_routes: config.max_pending_routes,
            max_relay_reservation_retries: config.max_relay_reservation_retries,
            autonat_max_peer_addresses: config.autonat_max_peer_addresses,
            autonat_confidence_max: config.autonat_confidence_max,
        }
    }
}

impl From<NetworkAddressScopeV1> for AddressPolicy {
    fn from(scope: NetworkAddressScopeV1) -> Self {
        match scope {
            NetworkAddressScopeV1::LoopbackOnly => Self::LoopbackOnly,
            NetworkAddressScopeV1::LanOnly => Self::LanOnly,
            NetworkAddressScopeV1::InternetOnly => Self::InternetOnly,
            NetworkAddressScopeV1::Hybrid => Self::Hybrid,
            NetworkAddressScopeV1::RelayOnly => Self::RelayOnly,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkSettingsV1 {
    pub version: u16,
    pub address_scope: NetworkAddressScopeV1,
    pub listen_on_interfaces: bool,
    pub tcp_port: u16,
    pub quic_port: u16,
    #[serde(default)]
    pub auto_connect_authorized: bool,
    #[serde(default)]
    pub disconnected_peers: Vec<String>,
    #[serde(default)]
    pub relay_addresses: Vec<String>,
    #[serde(default)]
    pub storage_addresses: Vec<String>,
    #[serde(default)]
    pub bootstrap_multiaddrs: Vec<String>,
    #[serde(default)]
    pub traversal: NetworkTraversalSettingsV1,
    #[serde(default)]
    pub network_seed_public_key: Option<String>,
    #[serde(default)]
    pub network_seed_network_id: Option<String>,
    /// Compatibility key name. This enables group streams for the configured
    /// address scope; it is not restricted to loopback.
    #[serde(default)]
    pub loopback_groups: bool,
}

impl Default for NetworkSettingsV1 {
    fn default() -> Self {
        Self {
            version: 1,
            address_scope: NetworkAddressScopeV1::Hybrid,
            listen_on_interfaces: true,
            tcp_port: crate::sandbox_profile::DIRECT_TCP_PORT,
            quic_port: crate::sandbox_profile::DIRECT_QUIC_PORT,
            auto_connect_authorized: false,
            disconnected_peers: Vec::new(),
            relay_addresses: Vec::new(),
            storage_addresses: Vec::new(),
            bootstrap_multiaddrs: Vec::new(),
            traversal: NetworkTraversalSettingsV1::default(),
            network_seed_public_key: None,
            network_seed_network_id: None,
            loopback_groups: true,
        }
    }
}

impl NetworkSettingsV1 {
    pub fn validate_release_seed_set(
        bytes: &[u8],
        public_key: &str,
        network_id: &str,
        now_ms: u64,
    ) -> Result<(), AslError> {
        let mut settings = Self {
            address_scope: NetworkAddressScopeV1::InternetOnly,
            network_seed_public_key: Some(public_key.to_owned()),
            network_seed_network_id: Some(network_id.to_owned()),
            ..Self::default()
        };
        settings.apply_signed_seeds(bytes, now_ms)?;
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self, AslError> {
        let Some(bytes) = read_optional_file(path)? else {
            return Ok(Self::default());
        };
        let settings: Self =
            serde_json::from_slice(&bytes).map_err(|_| AslError::InvalidIdentity)?;
        if settings.version != 1 {
            return Err(AslError::InvalidIdentity);
        }
        settings.validate()?;
        Ok(settings)
    }

    pub(crate) fn load_with_packaged_seed_trust(
        profile_path: &Path,
        packaged_path: &Path,
    ) -> Result<Self, AslError> {
        let mut settings = Self::load(profile_path)?;
        if !settings.import_packaged_seed_trust_if_missing(packaged_path)? {
            return Ok(settings);
        }

        let bytes = serde_json::to_vec(&settings).map_err(|_| AslError::InvalidIdentity)?;
        crate::paths::validate_existing_components(profile_path)?;
        let staging = profile_path.with_extension(format!("{:032x}.tmp", rand::random::<u128>()));
        {
            let mut output = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&staging)?;
            if let Err(error) = output.write_all(&bytes).and_then(|()| output.sync_all()) {
                drop(output);
                let _ = fs::remove_file(&staging);
                return Err(error.into());
            }
        }
        if profile_path.try_exists()? {
            fs::remove_file(profile_path)?;
        }
        if let Err(error) = fs::rename(&staging, profile_path) {
            let _ = fs::remove_file(&staging);
            return Err(error.into());
        }
        Ok(settings)
    }

    pub fn address_policy(&self) -> AddressPolicy {
        self.address_scope.into()
    }

    pub fn with_relay_only_override(mut self, enabled: bool) -> Result<Self, AslError> {
        if enabled {
            self.address_scope = NetworkAddressScopeV1::RelayOnly;
            self.listen_on_interfaces = false;
            self.bootstrap_multiaddrs.clear();
        }
        self.validate()?;
        Ok(self)
    }

    pub fn set_peer_disconnected(
        &mut self,
        peer_id: &str,
        disconnected: bool,
    ) -> Result<(), AslError> {
        if !is_canonical_peer_id(peer_id) {
            return Err(AslError::InvalidIdentity);
        }
        if disconnected {
            if !self.disconnected_peers.iter().any(|peer| peer == peer_id) {
                if self.disconnected_peers.len() >= MAX_DISCONNECTED_PEERS {
                    return Err(AslError::InvalidPolicyState);
                }
                self.disconnected_peers.push(peer_id.to_owned());
                self.disconnected_peers.sort();
            }
        } else {
            self.disconnected_peers.retain(|peer| peer != peer_id);
        }
        self.validate()
    }

    pub fn listener_address(&self, port: u16) -> SocketAddr {
        let ip = match self.address_scope {
            NetworkAddressScopeV1::LoopbackOnly => Ipv4Addr::LOCALHOST,
            NetworkAddressScopeV1::LanOnly
            | NetworkAddressScopeV1::InternetOnly
            | NetworkAddressScopeV1::Hybrid
            | NetworkAddressScopeV1::RelayOnly => Ipv4Addr::UNSPECIFIED,
        };
        SocketAddr::new(IpAddr::V4(ip), port)
    }

    pub fn validate(&self) -> Result<(), AslError> {
        let traversal = self.traversal.transport_config()?;
        if self.relay_addresses.len() > usize::from(traversal.max_relay_endpoints)
            || self.storage_addresses.len() > 8
            || self.bootstrap_multiaddrs.len() > MAX_BOOTSTRAP_ADDRESSES
            || self.disconnected_peers.len() > MAX_DISCONNECTED_PEERS
            || self
                .relay_addresses
                .iter()
                .any(|address| address.len() > MAX_RELAY_ENDPOINT_BYTES)
            || self
                .storage_addresses
                .iter()
                .any(|address| address.len() > MAX_RELAY_ENDPOINT_BYTES)
            || self
                .disconnected_peers
                .iter()
                .any(|peer| !is_canonical_peer_id(peer))
            || self
                .disconnected_peers
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                != self.disconnected_peers.len()
            || (self.address_scope == NetworkAddressScopeV1::RelayOnly
                && (self.listen_on_interfaces || self.relay_addresses.is_empty()))
        {
            return Err(AslError::InvalidIdentity);
        }
        let mut unique_relays = std::collections::HashSet::new();
        for address in &self.relay_addresses {
            let parsed = relay_endpoint_config(address).map_err(|_| AslError::InvalidIdentity)?;
            if !unique_relays.insert(parsed) {
                return Err(AslError::InvalidIdentity);
            }
        }
        let mut unique_storage = std::collections::HashSet::new();
        for address in &self.storage_addresses {
            let parsed = relay_endpoint_config(address).map_err(|_| AslError::InvalidIdentity)?;
            if !unique_storage.insert(parsed) {
                return Err(AslError::InvalidIdentity);
            }
        }
        for address in &self.bootstrap_multiaddrs {
            parse_bootstrap_multiaddr(address, self.address_policy())
                .map_err(|_| AslError::InvalidIdentity)?;
        }
        if self
            .network_seed_public_key
            .as_ref()
            .is_some_and(|key| parse_hex32(key).is_err())
            || (self.network_seed_public_key.is_some() && self.network_seed_network_id.is_none())
            || self
                .network_seed_network_id
                .as_ref()
                .is_some_and(|id| id.is_empty() || id.len() > 128)
        {
            return Err(AslError::InvalidIdentity);
        }
        Ok(())
    }

    /// Explicit settings win over a packaged seed file. A packaged file is
    /// ignored unless this profile configures the release Ed25519 public key.
    pub(crate) fn apply_packaged_bootstrap(
        &mut self,
        path: &Path,
        now_ms: u64,
    ) -> Result<(), AslError> {
        if !self.bootstrap_multiaddrs.is_empty() {
            return Ok(());
        }
        let Some(bytes) = read_optional_file(path)? else {
            return Ok(());
        };
        if self.network_seed_public_key.is_none() {
            return Ok(());
        }
        self.apply_signed_seeds(&bytes, now_ms)
    }

    pub(crate) fn install_packaged_settings_if_missing(
        profile_path: &Path,
        packaged_path: &Path,
    ) -> Result<bool, AslError> {
        if read_optional_file(profile_path)?.is_some() {
            return Ok(false);
        }
        let Some(bytes) = read_optional_file(packaged_path)? else {
            return Ok(false);
        };
        let settings: Self =
            serde_json::from_slice(&bytes).map_err(|_| AslError::InvalidIdentity)?;
        validate_packaged_seed_settings(&settings)?;

        let mut output = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(profile_path)
        {
            Ok(output) => output,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        if let Err(error) = output.write_all(&bytes).and_then(|()| output.sync_all()) {
            drop(output);
            let _ = fs::remove_file(profile_path);
            return Err(error.into());
        }
        Ok(true)
    }

    pub(crate) fn import_packaged_seed_trust_if_missing(
        &mut self,
        packaged_path: &Path,
    ) -> Result<bool, AslError> {
        if self.network_seed_public_key.is_some() || self.network_seed_network_id.is_some() {
            return Ok(false);
        }
        let Some(bytes) = read_optional_file(packaged_path)? else {
            return Ok(false);
        };
        let packaged: Self =
            serde_json::from_slice(&bytes).map_err(|_| AslError::InvalidIdentity)?;
        validate_packaged_seed_settings(&packaged)?;

        self.network_seed_public_key = packaged.network_seed_public_key;
        self.network_seed_network_id = packaged.network_seed_network_id;
        self.validate()?;
        Ok(true)
    }

    pub(crate) fn signed_seed_file_status(
        &self,
        path: &Path,
        now_ms: u64,
    ) -> Result<Option<SignedNetworkSeedsStatusV1>, AslError> {
        read_optional_file(path)?
            .map(|bytes| {
                self.verify_signed_seeds(&bytes, now_ms)
                    .map(|seeds| seeds.status)
            })
            .transpose()
    }

    pub(crate) fn signed_seed_status(
        &self,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<SignedNetworkSeedsStatusV1, AslError> {
        self.verify_signed_seeds(bytes, now_ms)
            .map(|seeds| seeds.status)
    }

    pub(crate) fn apply_signed_seeds(&mut self, bytes: &[u8], now_ms: u64) -> Result<(), AslError> {
        let verified = self.verify_signed_seeds(bytes, now_ms)?;
        self.bootstrap_multiaddrs.extend(verified.addresses);
        for address in verified.relay_addresses {
            let endpoint =
                relay_endpoint_config(&address).map_err(|_| AslError::InvalidIdentity)?;
            if !self.relay_addresses.iter().any(|current| {
                relay_endpoint_config(current).is_ok_and(|existing| existing == endpoint)
            }) {
                self.relay_addresses.push(address);
            }
        }
        for address in verified.storage_addresses {
            let endpoint =
                relay_endpoint_config(&address).map_err(|_| AslError::InvalidIdentity)?;
            if !self.storage_addresses.iter().any(|current| {
                relay_endpoint_config(current).is_ok_and(|existing| existing == endpoint)
            }) {
                self.storage_addresses.push(address);
            }
        }
        self.validate()
    }

    fn verify_signed_seeds(
        &self,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<VerifiedNetworkSeedsV1, AslError> {
        if bytes.len() as u64 > MAX_NETWORK_SETTINGS_BYTES {
            return Err(AslError::QuotaExceeded);
        }
        let seeds: NetworkSeedsV1 =
            serde_json::from_slice(bytes).map_err(|_| AslError::InvalidIdentity)?;
        let key = self
            .network_seed_public_key
            .as_deref()
            .ok_or(AslError::InvalidIdentity)?;
        let key =
            VerifyingKey::from_bytes(&parse_hex32(key)?).map_err(|_| AslError::InvalidIdentity)?;
        let signature = parse_hex64(&seeds.signature)?;
        let payload = serde_json::to_vec(&seeds.payload).map_err(|_| AslError::InvalidIdentity)?;
        key.verify_strict(&payload, &Signature::from_bytes(&signature))
            .map_err(|_| AslError::InvalidIdentity)?;
        if self.network_seed_network_id.as_deref() != Some(seeds.payload.network_id.as_str()) {
            return Err(AslError::InvalidIdentity);
        }
        seeds.payload.validate(now_ms)?;
        let status = SignedNetworkSeedsStatusV1 {
            version: seeds.payload.version,
            network_id: seeds.payload.network_id.clone(),
            generated_at_ms: seeds.payload.generated_at_ms,
            expires_at_ms: seeds.payload.expires_at_ms,
            node_count: seeds.payload.nodes.len(),
            accepted_address_count: 0,
        };
        let mut addresses = Vec::new();
        let mut relay_addresses = Vec::new();
        let mut storage_addresses = Vec::new();
        for node in seeds.payload.nodes {
            let expected_peer = asl_types::ids::PeerId::from_bytes(
                bs58::decode(&node.peer_id)
                    .into_vec()
                    .map_err(|_| AslError::InvalidIdentity)?,
            )
            .map_err(|_| AslError::InvalidIdentity)?;
            for address in node.multiaddrs {
                let (peer, _, _) = match parse_bootstrap_multiaddr(&address, self.address_policy())
                {
                    Ok(endpoint) => endpoint,
                    Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => continue,
                    Err(_) => return Err(AslError::InvalidIdentity),
                };
                if peer != expected_peer {
                    return Err(AslError::InvalidIdentity);
                }
                if node.roles.iter().any(|role| role == "relay") {
                    relay_endpoint_config(&address).map_err(|_| AslError::InvalidIdentity)?;
                    relay_addresses.push(address.clone());
                }
                if node.roles.iter().any(|role| role == "storage") {
                    relay_endpoint_config(&address).map_err(|_| AslError::InvalidIdentity)?;
                    storage_addresses.push(address.clone());
                }
                addresses.push(address);
            }
        }
        if addresses.is_empty()
            || addresses.len() > MAX_BOOTSTRAP_ADDRESSES
            || relay_addresses.len() > usize::from(self.traversal.max_relay_endpoints)
            || storage_addresses.len() > 8
        {
            return Err(AslError::InvalidIdentity);
        }
        let mut status = status;
        status.accepted_address_count = addresses.len();
        Ok(VerifiedNetworkSeedsV1 {
            status,
            addresses,
            relay_addresses,
            storage_addresses,
        })
    }
}

fn validate_packaged_seed_settings(settings: &NetworkSettingsV1) -> Result<(), AslError> {
    settings.validate()?;
    if settings.network_seed_public_key.is_none()
        || settings.network_seed_network_id.is_none()
        || settings.address_scope != NetworkAddressScopeV1::Hybrid
        || !settings.listen_on_interfaces
        || settings.tcp_port != crate::sandbox_profile::DIRECT_TCP_PORT
        || settings.quic_port != crate::sandbox_profile::DIRECT_QUIC_PORT
        || settings.auto_connect_authorized
        || !settings.disconnected_peers.is_empty()
        || !settings.relay_addresses.is_empty()
        || !settings.storage_addresses.is_empty()
        || !settings.bootstrap_multiaddrs.is_empty()
        || !settings.loopback_groups
    {
        return Err(AslError::InvalidIdentity);
    }
    Ok(())
}

fn is_canonical_peer_id(value: &str) -> bool {
    let Ok(bytes) = bs58::decode(value).into_vec() else {
        return false;
    };
    asl_types::ids::PeerId::from_bytes(bytes)
        .is_ok_and(|peer| bs58::encode(peer.as_bytes()).into_string() == value)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkSeedsV1 {
    payload: NetworkSeedsPayloadV1,
    signature: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkSeedsPayloadV1 {
    version: u16,
    network_id: String,
    generated_at_ms: u64,
    expires_at_ms: u64,
    nodes: Vec<NetworkSeedNodeV1>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkSeedNodeV1 {
    operator_id: String,
    peer_id: String,
    multiaddrs: Vec<String>,
    roles: Vec<String>,
}

impl NetworkSeedsPayloadV1 {
    fn validate(&self, now_ms: u64) -> Result<(), AslError> {
        if self.version != 1
            || self.network_id.is_empty()
            || self.network_id.len() > 128
            || self.generated_at_ms > now_ms
            || self.expires_at_ms <= now_ms
            || self.nodes.is_empty()
            || self.nodes.len() > MAX_BOOTSTRAP_NODES
        {
            return Err(AslError::InvalidIdentity);
        }
        let mut peers = std::collections::HashSet::new();
        for node in &self.nodes {
            if node.operator_id.is_empty()
                || node.operator_id.len() > 128
                || node.peer_id.is_empty()
                || node.peer_id.len() > 128
                || !peers.insert(node.peer_id.as_str())
                || node.multiaddrs.is_empty()
                || node.multiaddrs.len() > MAX_BOOTSTRAP_ADDRESSES_PER_NODE
                || node.roles.is_empty()
                || node
                    .roles
                    .iter()
                    .collect::<std::collections::HashSet<_>>()
                    .len()
                    != node.roles.len()
                || node.roles.iter().any(|role| {
                    !matches!(role.as_str(), "bootstrap" | "relay" | "autonat" | "storage")
                })
            {
                return Err(AslError::InvalidIdentity);
            }
        }
        Ok(())
    }
}

fn parse_hex32(value: &str) -> Result<[u8; 32], AslError> {
    let value = value.strip_prefix("0x").unwrap_or(value);
    if value.len() != 64 {
        return Err(AslError::InvalidIdentity);
    }
    let mut bytes = [0; 32];
    alloy_primitives::hex::decode_to_slice(value, &mut bytes)
        .map_err(|_| AslError::InvalidIdentity)?;
    Ok(bytes)
}

fn parse_hex64(value: &str) -> Result<[u8; 64], AslError> {
    let value = value.strip_prefix("0x").unwrap_or(value);
    if value.len() != 128 {
        return Err(AslError::InvalidIdentity);
    }
    let mut bytes = [0; 64];
    alloy_primitives::hex::decode_to_slice(value, &mut bytes)
        .map_err(|_| AslError::InvalidIdentity)?;
    Ok(bytes)
}

fn read_optional_file(path: &Path) -> Result<Option<Vec<u8>>, AslError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if !metadata.file_type().is_file() || metadata.len() > MAX_NETWORK_SETTINGS_BYTES {
        return Err(AslError::InvalidIdentity);
    }
    let file = File::open(path)?;
    let mut reader = file.take(MAX_NETWORK_SETTINGS_BYTES.saturating_add(1));
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    reader.read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_NETWORK_SETTINGS_BYTES {
        return Err(AslError::InvalidIdentity);
    }
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    use super::*;

    static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(1);

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let base = std::env::temp_dir().join("asl-test-network-settings");
            let root = base.join(format!(
                "settings-{}-{}",
                std::process::id(),
                NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&root).unwrap();
            Self(root)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let Some(name) = self.0.file_name().and_then(|name| name.to_str()) else {
                return;
            };
            let base = self
                .0
                .parent()
                .and_then(|parent| parent.canonicalize().ok());
            let root = self.0.canonicalize().ok();
            if name.starts_with("settings-")
                && base
                    .as_ref()
                    .zip(root.as_ref())
                    .is_some_and(|(base, root)| {
                        root.starts_with(base) && root.parent() == Some(base.as_path())
                    })
            {
                let _ = fs::remove_dir_all(root.unwrap());
            }
        }
    }

    #[test]
    fn missing_settings_default_to_hybrid_autoconnect_endpoints() {
        let directory = TestDirectory::new();
        let settings = NetworkSettingsV1::load(&directory.0.join("settings.json")).unwrap();
        assert_eq!(settings, NetworkSettingsV1::default());
        assert_eq!(settings.address_policy(), AddressPolicy::Hybrid);
        assert!(settings.listen_on_interfaces);
        assert_eq!(settings.tcp_port, crate::sandbox_profile::DIRECT_TCP_PORT);
        assert_eq!(settings.quic_port, crate::sandbox_profile::DIRECT_QUIC_PORT);
        assert!(!settings.auto_connect_authorized);
        assert!(settings.disconnected_peers.is_empty());
        assert!(settings.loopback_groups);
    }

    #[test]
    fn signed_package_settings_install_for_a_new_profile_without_overwriting_user_settings() {
        let directory = TestDirectory::new();
        let profile = directory.0.join("profile/network-settings-v1.json");
        let packaged = directory.0.join("install/assets/network-settings-v1.json");
        fs::create_dir_all(profile.parent().unwrap()).unwrap();
        fs::create_dir_all(packaged.parent().unwrap()).unwrap();
        let packaged_settings = NetworkSettingsV1 {
            network_seed_public_key: Some("11".repeat(32)),
            network_seed_network_id: Some("asl-test-network".into()),
            ..NetworkSettingsV1::default()
        };
        fs::write(&packaged, serde_json::to_vec(&packaged_settings).unwrap()).unwrap();

        assert!(
            NetworkSettingsV1::install_packaged_settings_if_missing(&profile, &packaged).unwrap()
        );
        assert_eq!(
            NetworkSettingsV1::load(&profile).unwrap(),
            packaged_settings
        );

        let mut user_settings = packaged_settings.clone();
        user_settings.address_scope = NetworkAddressScopeV1::LanOnly;
        fs::write(&profile, serde_json::to_vec(&user_settings).unwrap()).unwrap();
        assert!(
            !NetworkSettingsV1::install_packaged_settings_if_missing(&profile, &packaged).unwrap()
        );
        assert_eq!(NetworkSettingsV1::load(&profile).unwrap(), user_settings);
    }

    #[test]
    fn packaged_seed_trust_fills_missing_pin_without_overwriting_existing_network_preferences() {
        let directory = TestDirectory::new();
        let profile = directory.0.join("profile/network-settings-v1.json");
        let packaged = directory.0.join("install/assets/network-settings-v1.json");
        fs::create_dir_all(profile.parent().unwrap()).unwrap();
        fs::create_dir_all(packaged.parent().unwrap()).unwrap();
        let packaged_settings = NetworkSettingsV1 {
            network_seed_public_key: Some("11".repeat(32)),
            network_seed_network_id: Some("asl-release-network".into()),
            ..NetworkSettingsV1::default()
        };
        fs::write(&packaged, serde_json::to_vec(&packaged_settings).unwrap()).unwrap();

        let existing = NetworkSettingsV1 {
            address_scope: NetworkAddressScopeV1::LanOnly,
            listen_on_interfaces: false,
            tcp_port: 0,
            quic_port: 0,
            loopback_groups: false,
            ..NetworkSettingsV1::default()
        };
        fs::write(&profile, serde_json::to_vec(&existing).unwrap()).unwrap();
        let existing =
            NetworkSettingsV1::load_with_packaged_seed_trust(&profile, &packaged).unwrap();

        assert_eq!(NetworkSettingsV1::load(&profile).unwrap(), existing);
        assert_eq!(existing.address_scope, NetworkAddressScopeV1::LanOnly);
        assert!(!existing.listen_on_interfaces);
        assert_eq!(existing.tcp_port, 0);
        assert_eq!(existing.quic_port, 0);
        assert!(!existing.loopback_groups);
        assert_eq!(
            existing.network_seed_public_key.as_deref(),
            Some("11".repeat(32).as_str())
        );
        assert_eq!(
            existing.network_seed_network_id.as_deref(),
            Some("asl-release-network")
        );

        let mut custom = existing.clone();
        custom.network_seed_public_key = Some("22".repeat(32));
        custom.network_seed_network_id = Some("user-network".into());
        assert!(
            !custom
                .import_packaged_seed_trust_if_missing(&packaged)
                .unwrap()
        );
        fs::write(&profile, serde_json::to_vec(&custom).unwrap()).unwrap();
        let custom = NetworkSettingsV1::load_with_packaged_seed_trust(&profile, &packaged).unwrap();
        assert_eq!(NetworkSettingsV1::load(&profile).unwrap(), custom);
        assert_eq!(
            custom.network_seed_public_key.as_deref(),
            Some("22".repeat(32).as_str())
        );
        assert_eq!(
            custom.network_seed_network_id.as_deref(),
            Some("user-network")
        );
    }

    #[test]
    fn package_settings_without_a_trusted_seed_pin_are_rejected() {
        let directory = TestDirectory::new();
        let profile = directory.0.join("profile/network-settings-v1.json");
        let packaged = directory.0.join("install/assets/network-settings-v1.json");
        fs::create_dir_all(profile.parent().unwrap()).unwrap();
        fs::create_dir_all(packaged.parent().unwrap()).unwrap();
        fs::write(
            &packaged,
            serde_json::to_vec(&NetworkSettingsV1 {
                address_scope: NetworkAddressScopeV1::InternetOnly,
                loopback_groups: true,
                ..NetworkSettingsV1::default()
            })
            .unwrap(),
        )
        .unwrap();

        assert!(
            NetworkSettingsV1::install_packaged_settings_if_missing(&profile, &packaged).is_err()
        );
        assert!(!profile.exists());
    }

    #[test]
    fn signed_seed_relay_roles_become_automatic_reservation_targets() {
        use ed25519_dalek::Signer;

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let signer = ed25519_dalek::SigningKey::from_bytes(&[0x37; 32]);
        let peers = [
            libp2p_identity::Keypair::generate_ed25519()
                .public()
                .to_peer_id(),
            libp2p_identity::Keypair::generate_ed25519()
                .public()
                .to_peer_id(),
        ];
        let nodes = peers
            .iter()
            .enumerate()
            .map(|(index, peer)| NetworkSeedNodeV1 {
                operator_id: format!("operator-{index}"),
                peer_id: peer.to_string(),
                multiaddrs: vec![format!(
                    "/ip4/{}/tcp/{}/p2p/{peer}",
                    if index == 0 { "8.8.8.8" } else { "1.1.1.1" },
                    40_000 + index
                )],
                roles: vec!["bootstrap".into(), "relay".into(), "storage".into()],
            })
            .collect();
        let payload = NetworkSeedsPayloadV1 {
            version: 1,
            network_id: "asl-test".into(),
            generated_at_ms: now_ms.saturating_sub(1_000),
            expires_at_ms: now_ms + 60_000,
            nodes,
        };
        let signature = signer.sign(&serde_json::to_vec(&payload).unwrap());
        let envelope = NetworkSeedsV1 {
            payload,
            signature: alloy_primitives::hex::encode(signature.to_bytes()),
        };
        let bytes = serde_json::to_vec(&envelope).unwrap();
        NetworkSettingsV1::validate_release_seed_set(
            &bytes,
            &alloy_primitives::hex::encode(signer.verifying_key().to_bytes()),
            "asl-test",
            now_ms,
        )
        .unwrap();
        let mut settings = NetworkSettingsV1 {
            address_scope: NetworkAddressScopeV1::InternetOnly,
            network_seed_public_key: Some(alloy_primitives::hex::encode(
                signer.verifying_key().to_bytes(),
            )),
            network_seed_network_id: Some("asl-test".into()),
            loopback_groups: true,
            ..NetworkSettingsV1::default()
        };

        settings.apply_signed_seeds(&bytes, now_ms).unwrap();

        assert_eq!(settings.bootstrap_multiaddrs.len(), 2);
        assert_eq!(settings.relay_addresses.len(), 2);
        assert_eq!(settings.storage_addresses.len(), 2);
        assert!(
            settings
                .relay_addresses
                .iter()
                .any(|address| address.ends_with(&peers[1].to_string()))
        );
    }

    #[test]
    fn release_seed_validation_rejects_addresses_the_runtime_cannot_dial() {
        use ed25519_dalek::Signer;

        let signer = ed25519_dalek::SigningKey::from_bytes(&[0x41; 32]);
        let peers = [
            libp2p_identity::Keypair::generate_ed25519()
                .public()
                .to_peer_id(),
            libp2p_identity::Keypair::generate_ed25519()
                .public()
                .to_peer_id(),
        ];
        let payload = NetworkSeedsPayloadV1 {
            version: 1,
            network_id: "asl-test".into(),
            generated_at_ms: 1_000,
            expires_at_ms: 10_000,
            nodes: peers
                .iter()
                .enumerate()
                .map(|(index, peer)| NetworkSeedNodeV1 {
                    operator_id: format!("operator-{index}"),
                    peer_id: peer.to_string(),
                    multiaddrs: vec![format!(
                        "/dns4/bootstrap-{index}.example.org/tcp/4001/p2p/{peer}"
                    )],
                    roles: vec!["bootstrap".into(), "relay".into(), "storage".into()],
                })
                .collect(),
        };
        let signature = signer.sign(&serde_json::to_vec(&payload).unwrap());
        let envelope = NetworkSeedsV1 {
            payload,
            signature: alloy_primitives::hex::encode(signature.to_bytes()),
        };
        let bytes = serde_json::to_vec(&envelope).unwrap();

        assert!(
            NetworkSettingsV1::validate_release_seed_set(
                &bytes,
                &alloy_primitives::hex::encode(signer.verifying_key().to_bytes()),
                "asl-test",
                2_000,
            )
            .is_err()
        );
    }

    #[test]
    fn signed_seed_payload_accepts_optional_storage_nodes() {
        let now_ms = 2_000;
        let payload = NetworkSeedsPayloadV1 {
            version: 1,
            network_id: "asl-test".into(),
            generated_at_ms: 1_000,
            expires_at_ms: 10_000,
            nodes: [
                (
                    "operator-1",
                    "12D3KooWFRRvKk3BbR7hAsFRPDG8wZQemwpDMxQJcxDJoHxD5wPV",
                    "8.8.8.8",
                ),
                (
                    "operator-2",
                    "12D3KooWGWdkvk21zsEjQdCCe9FsM4Vr7EtG9U6Fuha5MkNfDa9e",
                    "1.1.1.1",
                ),
                (
                    "operator-3",
                    "12D3KooWLeL6nd1o4zsVCmHtxR5uztjSxLoKzA2r5sPmVhKVLD8o",
                    "9.9.9.9",
                ),
            ]
            .into_iter()
            .map(|(operator_id, peer_id, ip)| NetworkSeedNodeV1 {
                operator_id: operator_id.into(),
                peer_id: peer_id.into(),
                multiaddrs: vec![format!("/ip4/{ip}/tcp/4001/p2p/{peer_id}")],
                roles: vec!["bootstrap".into(), "relay".into()],
            })
            .collect(),
        };

        assert!(payload.validate(now_ms).is_ok());

        let mut single_storage = payload;
        single_storage.nodes[0].roles.push("storage".into());
        assert!(single_storage.validate(now_ms).is_ok());
    }

    #[test]
    fn settings_load_versioned_scope_and_listener_choices() {
        let directory = TestDirectory::new();
        let path = directory.0.join("settings.json");
        let settings = NetworkSettingsV1 {
            version: 1,
            address_scope: NetworkAddressScopeV1::LanOnly,
            listen_on_interfaces: true,
            tcp_port: 0,
            quic_port: 40_000,
            relay_addresses: vec![],
            storage_addresses: vec![],
            bootstrap_multiaddrs: vec![],
            traversal: NetworkTraversalSettingsV1::default(),
            network_seed_public_key: None,
            network_seed_network_id: None,
            auto_connect_authorized: false,
            disconnected_peers: vec![],
            loopback_groups: false,
        };
        fs::write(&path, serde_json::to_vec(&settings).unwrap()).unwrap();
        assert_eq!(NetworkSettingsV1::load(&path).unwrap(), settings);
        assert_eq!(settings.address_policy(), AddressPolicy::LanOnly);
    }

    #[test]
    fn disconnected_peer_setting_survives_reload_and_explicit_reconnect() {
        let directory = TestDirectory::new();
        let path = directory.0.join("settings.json");
        let peer = libp2p_identity::Keypair::generate_ed25519()
            .public()
            .to_peer_id()
            .to_string();
        let mut settings = NetworkSettingsV1::default();

        settings.set_peer_disconnected(&peer, true).unwrap();
        fs::write(&path, serde_json::to_vec(&settings).unwrap()).unwrap();
        let mut loaded = NetworkSettingsV1::load(&path).unwrap();
        assert_eq!(
            loaded.disconnected_peers.as_slice(),
            std::slice::from_ref(&peer)
        );

        loaded.set_peer_disconnected(&peer, false).unwrap();
        assert!(loaded.disconnected_peers.is_empty());
    }

    #[test]
    fn disconnected_peer_setting_rejects_invalid_and_duplicate_peer_ids() {
        let mut settings = NetworkSettingsV1::default();
        assert!(
            settings
                .set_peer_disconnected("not-a-peer-id", true)
                .is_err()
        );

        let peer = libp2p_identity::Keypair::generate_ed25519()
            .public()
            .to_peer_id()
            .to_string();
        settings.set_peer_disconnected(&peer, true).unwrap();
        settings.disconnected_peers.push(peer);
        assert!(settings.validate().is_err());
    }

    #[test]
    fn settings_require_explicit_loopback_group_opt_in() {
        let directory = TestDirectory::new();
        let path = directory.0.join("settings.json");
        let mut value = serde_json::to_value(NetworkSettingsV1::default()).unwrap();
        value.as_object_mut().unwrap().remove("loopback_groups");
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(!NetworkSettingsV1::load(&path).unwrap().loopback_groups);

        value["loopback_groups"] = serde_json::json!(true);
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(NetworkSettingsV1::load(&path).unwrap().loopback_groups);

        value["loopback_groups"] = serde_json::json!("true");
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(NetworkSettingsV1::load(&path).is_err());
    }

    #[test]
    fn settings_allow_group_opt_in_with_lan_internet_and_relay() {
        let mut settings = NetworkSettingsV1 {
            loopback_groups: true,
            ..NetworkSettingsV1::default()
        };
        for scope in [
            NetworkAddressScopeV1::LanOnly,
            NetworkAddressScopeV1::InternetOnly,
            NetworkAddressScopeV1::Hybrid,
        ] {
            settings.address_scope = scope;
            assert!(settings.validate().is_ok());
        }

        let relay_peer_id = libp2p_identity::Keypair::generate_ed25519()
            .public()
            .to_peer_id();
        settings.relay_addresses = vec![format!("/ip4/127.0.0.1/tcp/4001/p2p/{relay_peer_id}")];
        for scope in [
            NetworkAddressScopeV1::LoopbackOnly,
            NetworkAddressScopeV1::RelayOnly,
            NetworkAddressScopeV1::InternetOnly,
        ] {
            settings.address_scope = scope;
            if scope == NetworkAddressScopeV1::RelayOnly {
                settings.listen_on_interfaces = false;
            }
            assert!(settings.validate().is_ok());
        }
    }

    #[test]
    fn listener_address_is_loopback_or_policy_scoped_interface_binding() {
        let mut settings = NetworkSettingsV1::default();
        assert_eq!(
            settings.listener_address(4_001),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 4_001)
        );

        settings.address_scope = NetworkAddressScopeV1::InternetOnly;
        assert_eq!(
            settings.listener_address(4_001),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 4_001)
        );
    }

    #[test]
    fn settings_reject_unknown_fields_wrong_versions_and_oversized_files() {
        let directory = TestDirectory::new();
        let path = directory.0.join("settings.json");
        let mut value = serde_json::to_value(NetworkSettingsV1::default()).unwrap();
        value["unexpected"] = serde_json::json!(true);
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(NetworkSettingsV1::load(&path).is_err());

        let mut value = serde_json::to_value(NetworkSettingsV1::default()).unwrap();
        value["version"] = serde_json::json!(2);
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(NetworkSettingsV1::load(&path).is_err());

        fs::write(&path, vec![b' '; MAX_NETWORK_SETTINGS_BYTES as usize + 1]).unwrap();
        assert!(NetworkSettingsV1::load(&path).is_err());
    }

    #[test]
    fn relay_only_requires_configured_relays_and_disables_interface_listening() {
        let relay_peer_id = libp2p_identity::Keypair::generate_ed25519()
            .public()
            .to_peer_id();
        let mut settings = NetworkSettingsV1 {
            address_scope: NetworkAddressScopeV1::RelayOnly,
            listen_on_interfaces: false,
            relay_addresses: vec![format!("/ip4/127.0.0.1/tcp/4001/p2p/{relay_peer_id}")],
            ..NetworkSettingsV1::default()
        };
        assert!(settings.validate().is_ok());

        settings.listen_on_interfaces = true;
        assert!(settings.validate().is_err());

        settings.listen_on_interfaces = false;
        settings.relay_addresses.clear();
        assert!(settings.validate().is_err());
    }
}
