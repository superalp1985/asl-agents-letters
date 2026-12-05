use std::collections::HashSet;

use asl_net::transport::TransportKind;
use asl_store::{dashboard::Dashboard, network_privacy::NetworkRuntimeState};
use asl_types::error::AslError;

use super::{
    AdmittedNetworkEvent, DeviceIdentity, NetRuntime, NetworkAdmissionStatus, NetworkCommand,
    NetworkEvent, NetworkSettingsV1, PendingDisconnects, STARTUP_TIMEOUT, SandboxLauncher,
    Supervisor, pairing, unix_time_ms,
};
use crate::paths::AppPaths;

impl Supervisor {
    pub(super) fn remembered_relay_addresses(&self) -> Vec<String> {
        Dashboard::load(&self.state_database)
            .ok()
            .and_then(|dashboard| dashboard.network_report)
            .map(|report| report.reserved_relay_addresses)
            .unwrap_or_default()
    }

    pub(super) fn request_offline_blob(
        &mut self,
        endpoint: &asl_net::relay::RelayEndpoint,
        request: asl_net::codec::BlobRequest,
    ) -> Result<asl_net::codec::BlobResponse, AslError> {
        let request_id = request.request_id.0;
        let expected_peer = asl_types::ids::PeerId::from_bytes(endpoint.peer_id.to_bytes())
            .map_err(|_| AslError::InvalidIdentity)?;
        let trusted_storage = self
            .network_settings
            .storage_addresses
            .iter()
            .any(|address| {
                asl_net::relay::relay_endpoint_config(address)
                    .ok()
                    .and_then(|bytes| asl_net::relay::parse_relay_endpoint_bytes(bytes).ok())
                    .and_then(|address| asl_net::relay::parse_relay_endpoint(&address).ok())
                    .is_some_and(|trusted| trusted == *endpoint)
            });
        if !trusted_storage {
            return Err(AslError::PolicyDenied);
        }
        let command = NetworkCommand::RequestBlob {
            endpoint: endpoint.clone(),
            request,
        };
        if !self.net.try_send(&command.into_ipc()?)? {
            return Err(AslError::SandboxUnavailable);
        }
        let (peer_id, response) = self
            .net
            .wait_for_blob_response(request_id, STARTUP_TIMEOUT)?;
        if peer_id != expected_peer || response.request_id.0 != request_id {
            return Err(AslError::InvalidIdentity);
        }
        Ok(response)
    }

    pub(super) fn sync_network_pause(
        &mut self,
        start_net: impl FnOnce(
            &SandboxLauncher,
            &DeviceIdentity,
            bool,
            asl_net::transport::TraversalConfig,
        ) -> Result<NetRuntime, AslError>,
        handler: &mut impl FnMut(&mut Self, AdmittedNetworkEvent) -> Result<(), AslError>,
    ) -> Result<bool, AslError> {
        let persisted = self.load_network_settings()?;
        let authorization_granted =
            !self.network_settings.auto_connect_authorized && persisted.auto_connect_authorized;
        let mut settings = if authorization_granted {
            persisted.clone()
        } else {
            self.network_settings.clone()
        };
        settings.auto_connect_authorized = persisted.auto_connect_authorized;
        settings.disconnected_peers = persisted.disconnected_peers;
        let paused = !settings.auto_connect_authorized || self.network_report.pause_requested()?;
        if !paused
            && self.network_report.runtime() == NetworkRuntimeState::Running
            && self.network_settings.disconnected_peers != settings.disconnected_peers
        {
            let previous = self
                .network_settings
                .disconnected_peers
                .iter()
                .collect::<std::collections::HashSet<_>>();
            let current = settings
                .disconnected_peers
                .iter()
                .collect::<std::collections::HashSet<_>>();
            for peer_text in current.symmetric_difference(&previous) {
                let peer_id = asl_types::ids::PeerId::from_bytes(
                    bs58::decode(peer_text.as_str())
                        .into_vec()
                        .map_err(|_| AslError::InvalidIdentity)?,
                )
                .map_err(|_| AslError::InvalidIdentity)?;
                let blocked = current.contains(peer_text);
                self.net
                    .send_startup_operation(|operation_id| NetworkCommand::SetPeerBlocked {
                        operation_id,
                        peer_id,
                        blocked,
                    })?;
            }
        }
        self.network_settings = settings;
        match (paused, self.network_report.runtime()) {
            (true, NetworkRuntimeState::Running) => {
                self.net.stop_for_pause()?;
                self.resource_providers.reset_resource_providers();
                self.profile_signing.reset_transport();
                let now = unix_time_ms()?;
                for (connection_id, peer_id) in std::mem::take(&mut self.transport_connections) {
                    let mut batch = self.handle_admitted_event(
                        NetworkEvent::PeerDisconnected { connection_id },
                        now,
                    )?;
                    for event in &mut batch.events {
                        if let AdmittedNetworkEvent::PeerDisconnected { peer_id: peer, .. } = event
                        {
                            *peer = Some(peer_id.clone());
                        }
                    }
                    self.dispatch_admission_batch(batch, handler)?;
                }
                if let Some(admission) = &mut self.admission {
                    admission.close_all();
                }
                self.pending_disconnects = PendingDisconnects::default();
                self.pending_pairing_prompts = pairing::PendingPairingPrompts::default();
                self.clear_group_transport();
                self.network_report.set_runtime(NetworkRuntimeState::Paused);
                self.reset_binding_transport()?;
                self.reset_contact_invite_transport()?;
                self.reset_contact_policy_sync_transport();
            }
            (true, NetworkRuntimeState::ResumeFailed) => {
                self.network_report.set_runtime(NetworkRuntimeState::Paused);
            }
            (false, NetworkRuntimeState::Paused) => {
                if self.network_admission_status != NetworkAdmissionStatus::Active {
                    self.reload_network_admission()?;
                }
                match self.restart_net(start_net) {
                    Ok(net) => {
                        self.net = net;
                        self.reload_dht_restore()?;
                        self.pump_dht_restore()?;
                        self.resource_providers.reset_resource_providers();
                        self.network_report
                            .set_runtime(NetworkRuntimeState::Running);
                        return Ok(true);
                    }
                    Err(error) => {
                        eprintln!("ASL peer network resume failed: {error}");
                        self.network_report
                            .set_runtime(NetworkRuntimeState::ResumeFailed);
                    }
                }
            }
            _ => {}
        }
        Ok(false)
    }

    fn reload_network_admission(&mut self) -> Result<(), AslError> {
        let paths = AppPaths::open_existing(&self.home)?;
        let admission = super::load_network_admission(
            &paths,
            &self.agent_identity,
            self.device_peer_id.clone(),
        )?;
        self.admission = admission.admission;
        self.chain_refresh = admission.refresh_worker;
        self.directory_reader = self
            .chain_refresh
            .as_ref()
            .map(|_| super::directory::DirectoryReader::spawn(paths.signed_device_directory()))
            .transpose()?;
        self.set_network_admission_status(admission.status);
        Ok(())
    }

    fn restart_net(
        &self,
        start_net: impl FnOnce(
            &SandboxLauncher,
            &DeviceIdentity,
            bool,
            asl_net::transport::TraversalConfig,
        ) -> Result<NetRuntime, AslError>,
    ) -> Result<NetRuntime, AslError> {
        let device = DeviceIdentity::load_protected(&self.device_key_path)?;
        if device.peer_id() != self.device_peer_id {
            return Err(AslError::InvalidIdentity);
        }
        let mut net = start_net(
            &self.launcher,
            &device,
            self.network_settings.loopback_groups,
            self.network_settings.traversal.transport_config()?,
        )?;
        net.apply_settings(
            &self.network_settings,
            &self.remembered_relay_addresses(),
        )?;
        Ok(net)
    }

    fn load_network_settings(&self) -> Result<NetworkSettingsV1, AslError> {
        let paths = AppPaths::open_existing(&self.home)?;
        let packaged_directory = self
            .launcher
            .directory()
            .ok_or(AslError::SandboxUnavailable)?;
        let mut settings = NetworkSettingsV1::load_with_packaged_seed_trust(
            &paths.network_settings_configuration(),
            &packaged_directory
                .join("assets")
                .join("network-settings-v1.json"),
        )?;
        let packaged_seeds = packaged_directory.join("assets").join("network-seeds.json");
        let profile_seeds = paths.network_seeds();
        let seeds = if profile_seeds.try_exists()? {
            &profile_seeds
        } else {
            &packaged_seeds
        };
        settings.apply_packaged_bootstrap(seeds, unix_time_ms()?)?;
        settings.with_relay_only_override(self.network_report.store().force_relay_only()?)
    }
}

impl NetRuntime {
    pub(super) fn is_running(&self) -> bool {
        self.writer.is_some()
    }

    fn stop_for_pause(&mut self) -> Result<(), AslError> {
        if let Some(child) = &mut self.child {
            child.terminate()?;
            self.child.take();
        }
        self.stop();
        *self = Self::default();
        Ok(())
    }

    pub(super) fn apply_settings(
        &mut self,
        settings: &NetworkSettingsV1,
        remembered_relays: &[String],
    ) -> Result<(), AslError> {
        settings.validate()?;
        self.send_startup_operation(|operation_id| NetworkCommand::SetAddressPolicy {
            operation_id,
            policy: settings.address_policy(),
        })?;

        for peer_text in &settings.disconnected_peers {
            let peer_id = asl_types::ids::PeerId::from_bytes(
                bs58::decode(peer_text)
                    .into_vec()
                    .map_err(|_| AslError::InvalidIdentity)?,
            )
            .map_err(|_| AslError::InvalidIdentity)?;
            self.send_startup_operation(|operation_id| NetworkCommand::SetPeerBlocked {
                operation_id,
                peer_id,
                blocked: true,
            })?;
        }

        let mut relay_addresses = HashSet::new();
        for address in remembered_relays
            .iter()
            .take(crate::relay_candidates::MAX_REMEMBERED_RELAYS)
        {
            if relay_addresses.len() >= usize::from(settings.traversal.max_relay_endpoints) {
                break;
            }
            if !relay_addresses.insert(address.clone()) {
                continue;
            }
            let endpoint = asl_net::relay::relay_endpoint_config(address)?;
            self.send_startup_operation(|operation_id| NetworkCommand::ReserveRelay {
                operation_id,
                address: endpoint,
            })?;
        }
        for address in &settings.relay_addresses {
            if relay_addresses.len() >= usize::from(settings.traversal.max_relay_endpoints) {
                break;
            }
            if !relay_addresses.insert(address.clone()) {
                continue;
            }
            let address = asl_net::relay::relay_endpoint_config(address)?;
            self.send_startup_operation(|operation_id| NetworkCommand::ReserveRelay {
                operation_id,
                address: address.clone(),
            })?;
        }

        for address in &settings.storage_addresses {
            if relay_addresses.len() >= usize::from(settings.traversal.max_relay_endpoints) {
                break;
            }
            if !relay_addresses.insert(address.clone()) {
                continue;
            }
            let address = asl_net::relay::relay_endpoint_config(address)?;
            self.send_startup_operation(|operation_id| NetworkCommand::ReserveRelay {
                operation_id,
                address,
            })?;
        }

        if matches!(
            settings.address_scope,
            crate::network_settings::NetworkAddressScopeV1::Hybrid
                | crate::network_settings::NetworkAddressScopeV1::InternetOnly
                | crate::network_settings::NetworkAddressScopeV1::RelayOnly
        ) {
            for address in crate::relay_candidates::active_recommended_relays() {
                if relay_addresses.len()
                    >= usize::from(settings.traversal.max_relay_endpoints)
                {
                    break;
                }
                let address = address.to_owned();
                if !relay_addresses.insert(address.clone()) {
                    continue;
                }
                let endpoint = asl_net::relay::relay_endpoint_config(&address)?;
                self.send_startup_operation(|operation_id| NetworkCommand::ReserveRelay {
                    operation_id,
                    address: endpoint,
                })?;
            }
        }

        if settings.listen_on_interfaces {
            for (kind, port) in [
                (TransportKind::Tcp, settings.tcp_port),
                (TransportKind::Quic, settings.quic_port),
            ] {
                if settings.address_scope == crate::network_settings::NetworkAddressScopeV1::LanOnly
                {
                    self.send_startup_operation(|operation_id| NetworkCommand::ListenLan {
                        operation_id,
                        kind,
                        port,
                    })?;
                } else {
                    self.send_startup_operation(|operation_id| NetworkCommand::Listen {
                        operation_id,
                        kind,
                        address: settings.listener_address(port),
                    })?;
                }
            }
        }
        // Peer dials must run after listeners are active. Starting both peers
        // together otherwise produces one-shot connection-refused failures.
        for address in &settings.bootstrap_multiaddrs {
            let (peer_id, kind, socket) =
                asl_net::transport::parse_bootstrap_multiaddr(address, settings.address_policy())
                    .map_err(|_| AslError::InvalidIdentity)?;
            self.send_startup_operation(|operation_id| NetworkCommand::Dial {
                operation_id,
                kind,
                address: socket,
                peer_id,
            })?;
        }
        Ok(())
    }

    pub(super) fn send_startup_operation(
        &mut self,
        command: impl FnOnce([u8; 16]) -> NetworkCommand,
    ) -> Result<(), AslError> {
        let operation_id = crate::profile::fresh_id()?;
        self.send(&command(operation_id).into_ipc()?)?;
        self.wait_for_operation(operation_id, STARTUP_TIMEOUT)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use std::{
        env, fs, io,
        net::{SocketAddr, TcpStream},
        thread,
        time::Duration,
    };

    use asl_store::{dashboard::Dashboard, open_store};

    use super::*;
    use crate::{
        ipc::{run_net_pipe_fixture, write_net_startup_prelude},
        paths::AppPaths,
        transfer::tests::Fixture,
    };

    fn socket_fixture(
        _: &SandboxLauncher,
        device: &DeviceIdentity,
        groups: bool,
        traversal: asl_net::transport::TraversalConfig,
    ) -> Result<NetRuntime, AslError> {
        let (net_input, mut core_output) = io::pipe()?;
        let (core_input, net_output) = io::pipe()?;
        write_net_startup_prelude(&mut core_output, device, groups, traversal)?;
        thread::spawn(move || {
            let _ = run_net_pipe_fixture(net_input, net_output);
        });
        NetRuntime::from_pipes(core_output, core_input, None, &device.peer_id())
    }

    fn listen_address(supervisor: &mut Supervisor) -> SocketAddr {
        loop {
            let event = supervisor
                .net
                .receive_network_event(STARTUP_TIMEOUT)
                .unwrap();
            if let NetworkEvent::Listening {
                kind: TransportKind::Tcp,
                address,
            } = NetworkEvent::try_from(event).unwrap()
            {
                return address;
            }
        }
    }

    #[test]
    fn p2p_pause_closes_tcp_listener_and_resumes_with_original_scope_and_identity() {
        let fixture = Fixture::new();
        let paths = AppPaths::open(fixture.path()).unwrap();
        let config = paths.network_settings_configuration();
        let settings = NetworkSettingsV1 {
            address_scope: crate::network_settings::NetworkAddressScopeV1::LoopbackOnly,
            listen_on_interfaces: true,
            tcp_port: 0,
            quic_port: 0,
            auto_connect_authorized: true,
            ..NetworkSettingsV1::default()
        };
        fs::write(&config, serde_json::to_vec(&settings).unwrap()).unwrap();
        let db = paths.state().join("asl.sqlite3");
        let store = open_store(&db).unwrap();
        let exe = env::current_exe().unwrap();
        let launcher = SandboxLauncher::new(exe.clone(), exe.clone(), exe).unwrap();

        store.set_network_pause_requested(true).unwrap();
        let mut supervisor = Supervisor::start_with_net(paths, launcher, |_, _, _, _| {
            panic!("saved pause started Net")
        })
        .unwrap();
        let second_paths = AppPaths::open_existing(fixture.path()).unwrap();
        let exe = env::current_exe().unwrap();
        let second_launcher = SandboxLauncher::new(exe.clone(), exe.clone(), exe).unwrap();
        assert!(matches!(
            Supervisor::start_with_net(second_paths, second_launcher, |_, _, _, _| {
                panic!("duplicate Core reached Net startup")
            }),
            Err(AslError::InvalidPolicyState)
        ));
        let local_peer = supervisor.device_peer_id.clone();
        let report = || Dashboard::load(&db).unwrap().network_report.unwrap();
        let mut handler = |_: &mut Supervisor, _| Ok(());
        assert!(report().runtime == NetworkRuntimeState::Paused);
        assert!(supervisor.ping_net().is_err());

        store.set_network_pause_requested(false).unwrap();
        assert!(
            !supervisor
                .sync_network_pause(|_, _, _, _| Err(AslError::SandboxUnavailable), &mut handler)
                .unwrap()
        );
        assert!(report().runtime == NetworkRuntimeState::ResumeFailed);
        assert!(
            !supervisor
                .sync_network_pause(
                    |_, _, _, _| panic!("resume must not retry itself"),
                    &mut handler
                )
                .unwrap()
        );
        store.set_network_pause_requested(true).unwrap();
        supervisor
            .sync_network_pause(socket_fixture, &mut handler)
            .unwrap();

        store.set_network_pause_requested(false).unwrap();
        assert!(
            supervisor
                .sync_network_pause(socket_fixture, &mut handler)
                .unwrap()
        );
        let first = listen_address(&mut supervisor);
        assert!(first.ip().is_loopback());
        assert!(TcpStream::connect_timeout(&first, Duration::from_secs(1)).is_ok());

        // A separately staged configuration must not widen the active Core's scope.
        let staged = NetworkSettingsV1 {
            address_scope: crate::network_settings::NetworkAddressScopeV1::Hybrid,
            ..settings
        };
        fs::write(&config, serde_json::to_vec(&staged).unwrap()).unwrap();
        store.set_network_pause_requested(true).unwrap();
        supervisor
            .sync_network_pause(socket_fixture, &mut handler)
            .unwrap();
        assert!(report().runtime == NetworkRuntimeState::Paused);
        assert_eq!(report().reserved_relays, 0);
        assert!(TcpStream::connect_timeout(&first, Duration::from_millis(500)).is_err());

        store.set_network_pause_requested(false).unwrap();
        assert!(
            supervisor
                .sync_network_pause(socket_fixture, &mut handler)
                .unwrap()
        );
        assert!(report().runtime == NetworkRuntimeState::Running);
        assert!(listen_address(&mut supervisor).ip().is_loopback());
        assert_eq!(supervisor.device_peer_id, local_peer);
        supervisor.ping_net().unwrap();
    }

    #[test]
    fn first_start_does_not_start_net_before_application_access_authorization() {
        let fixture = Fixture::new();
        let paths = AppPaths::open(fixture.path()).unwrap();
        let database = paths.state().join("asl.sqlite3");
        let exe = env::current_exe().unwrap();
        let launcher = SandboxLauncher::new(exe.clone(), exe.clone(), exe).unwrap();

        let supervisor = Supervisor::start_with_net(paths, launcher, |_, _, _, _| {
            panic!("Net must not start before application-level authorization")
        })
        .unwrap();

        assert!(!supervisor.network_settings.auto_connect_authorized);
        assert!(!supervisor.net.is_running());
        assert_eq!(
            Dashboard::load(&database)
                .unwrap()
                .network_report
                .unwrap()
                .runtime,
            NetworkRuntimeState::Paused
        );
    }
}
