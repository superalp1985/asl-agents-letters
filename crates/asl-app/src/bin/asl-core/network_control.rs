use std::{
    env,
    ffi::OsStr,
    fs,
    path::PathBuf,
    process::{Command, Stdio},
};

use asl_app::{
    identity_onboarding::{self, OnboardingPhaseV1},
    network_settings::{NetworkAddressScopeV1, NetworkSettingsV1},
    paths::AppPaths,
};
use asl_policy::snapshot_files::{PinnedHome, ProfileOwner};
use asl_store::{
    dashboard::Dashboard,
    group_state::{GroupInboundPolicy, GroupInboundSwitch},
    open_store,
};
use asl_types::error::AslError;

pub(super) fn set_relay_only(mode: &OsStr) -> Result<(), AslError> {
    set_network_flag(mode, |paths, store, enabled| {
        if enabled {
            NetworkSettingsV1::load(&paths.network_settings_configuration())?
                .with_relay_only_override(true)?;
        }
        store.set_force_relay_only(enabled)
    })
}

pub(super) fn set_pause(mode: &OsStr) -> Result<(), AslError> {
    set_network_flag(mode, |_, store, enabled| {
        store.set_network_pause_requested(enabled)
    })
}

pub(super) fn report() -> Result<(), AslError> {
    let home = PathBuf::from(env::var_os("ASL_HOME").ok_or(AslError::InvalidStorageRoot)?);
    let paths = AppPaths::open_existing(&home)?;
    let dashboard = Dashboard::load(&paths.existing_state_database()?)?;
    let runtime = dashboard
        .network_report
        .as_ref()
        .map(|report| report.runtime)
        .unwrap_or(asl_store::network_privacy::NetworkRuntimeState::Unknown);
    let discovered_peers = dashboard
        .network_report
        .as_ref()
        .map(|report| report.discovered_peers.clone())
        .unwrap_or_default();
    println!(
        "{}",
        serde_json::json!({
            "schema": "asl-network-report-v1",
            "runtime": runtime,
            "report": dashboard.network_report,
            "discovered_peers": discovered_peers,
            "network_pause_requested": dashboard.network_pause_requested,
            "logs": paths.logs(),
        })
    );
    Ok(())
}

pub(super) fn start() -> Result<(), AslError> {
    let home = PathBuf::from(env::var_os("ASL_HOME").ok_or(AslError::InvalidStorageRoot)?);
    let paths = AppPaths::open_existing(&home)?;
    let store = open_store(&paths.existing_state_database()?)?;
    store.set_network_pause_requested(true)?;
    std::thread::sleep(std::time::Duration::from_millis(100));
    store.set_network_pause_requested(false)?;
    let core_running = match ProfileOwner::core(paths.dos_root()) {
        Ok(owner) => {
            drop(owner);
            false
        }
        Err(AslError::InvalidPolicyState) => true,
        Err(error) => return Err(error),
    };
    if core_running {
        println!(
            "{}",
            serde_json::json!({"runtime":"start_requested","network_pause_requested":false})
        );
        return Ok(());
    }
    drop(store);
    let core = env::current_exe()?;
    let logs = paths.logs();
    fs::create_dir_all(logs)?;
    let stdout = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(logs.join("core.stdout.log"))?;
    let stderr = stdout.try_clone()?;
    let mut command = Command::new(core);
    command
        .env("ASL_HOME", paths.dos_root())
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        command.creation_flags(CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS);
    }
    let child = command.spawn()?;
    println!(
        "{}",
        serde_json::json!({"runtime":"starting","pid":child.id(),"network_pause_requested":false})
    );
    Ok(())
}

pub(super) fn stop() -> Result<(), AslError> {
    let home = PathBuf::from(env::var_os("ASL_HOME").ok_or(AslError::InvalidStorageRoot)?);
    let paths = AppPaths::open_existing(&home)?;
    open_store(&paths.existing_state_database()?)?.set_network_pause_requested(true)?;
    println!(
        "{}",
        serde_json::json!({
            "runtime": "stop_requested",
            "network_pause_requested": true,
            "note": "Core remains available; the peer network stops and can be restarted with --network start."
        })
    );
    Ok(())
}

pub(super) fn authorize(mode: &OsStr, onboard: bool) -> Result<(), AslError> {
    let enabled = match mode.to_str() {
        Some("on") => true,
        Some("off") => false,
        _ => return Err(AslError::InvalidMessage),
    };
    let home = PathBuf::from(env::var_os("ASL_HOME").ok_or(AslError::InvalidStorageRoot)?);
    let paths = AppPaths::open_existing(&home)?;
    let _pin = PinnedHome::open(paths.dos_root())?;
    let mut store = open_store(&paths.state().join("asl.sqlite3"))?;
    let forced_relay_only = store.force_relay_only()?;
    let path = paths.network_settings_configuration();
    let mut settings = NetworkSettingsV1::load(&path)?;

    if enabled {
        let onboarding = if paths.identity_onboarding_configuration().try_exists()? {
            if identity_onboarding::can_resume_onboarding(&paths)? {
                let status = identity_onboarding::onboard(&paths)?;
                match status.phase {
                    OnboardingPhaseV1::DirectoryInstalled => Some("directory_installed"),
                    OnboardingPhaseV1::ReadyToJoin => Some("ready_to_join"),
                    OnboardingPhaseV1::Prepared
                    | OnboardingPhaseV1::Submitted
                    | OnboardingPhaseV1::Revoked => return Err(AslError::InvalidIdentity),
                }
            } else if onboard {
                return Err(AslError::InvalidIdentity);
            } else {
                None
            }
        } else if onboard {
            return Err(AslError::InvalidIdentity);
        } else {
            None
        };
        let enable_local_listener =
            apply_app_network_authorization(&mut settings, forced_relay_only);
        settings.validate()?;
        let previous_pause = store.network_pause_requested()?;
        store.set_network_pause_requested(true)?;
        if enable_local_listener
            && let Err(error) = crate::firewall_control::set_peer_access(
                true,
                settings.tcp_port,
                settings.quic_port,
            )
        {
            let _ = store.set_network_pause_requested(previous_pause);
            return Err(error);
        }
        if let Err(error) = write_settings(&path, &settings) {
            if enable_local_listener {
                let _ = crate::firewall_control::set_peer_access(
                    false,
                    settings.tcp_port,
                    settings.quic_port,
                );
            }
            let _ = store.set_network_pause_requested(previous_pause);
            return Err(error);
        }
        store.set_network_pause_requested(previous_pause)?;
        asl_app::supervisor::set_direct_inbound_from_environment("answer")?;
        GroupInboundPolicy::set_switch(&mut store, GroupInboundSwitch::Browse, true)?;
        GroupInboundPolicy::set_switch(&mut store, GroupInboundSwitch::Answer, true)?;
        println!(
            "{}",
            serde_json::json!({
                "auto_connect_authorized": true,
                "network_scope": settings.address_scope,
                "restart_required": false,
                "identity_onboarding": onboarding
            })
        );
        return Ok(());
    } else {
        store.set_network_pause_requested(true)?;
        settings.auto_connect_authorized = false;
        write_settings(&path, &settings)?;
        crate::firewall_control::set_peer_access(false, settings.tcp_port, settings.quic_port)?;
    }
    println!(
        "{}",
        serde_json::json!({
            "auto_connect_authorized": enabled,
            "network_scope": settings.address_scope,
            "restart_required": false
        })
    );
    Ok(())
}

fn apply_app_network_authorization(
    settings: &mut NetworkSettingsV1,
    forced_relay_only: bool,
) -> bool {
    let enable_local_listener =
        !forced_relay_only && settings.address_scope != NetworkAddressScopeV1::RelayOnly;
    if enable_local_listener {
        settings.address_scope = NetworkAddressScopeV1::Hybrid;
        settings.listen_on_interfaces = true;
        settings.loopback_groups = true;
    }
    settings.auto_connect_authorized = true;
    enable_local_listener
}

pub(super) fn configure(args: &[std::ffi::OsString]) -> Result<(), AslError> {
    let args = configure_arguments(args)?;
    let home = PathBuf::from(env::var_os("ASL_HOME").ok_or(AslError::InvalidStorageRoot)?);
    let paths = AppPaths::open_existing(&home)?;
    let _pin = PinnedHome::open(paths.dos_root())?;
    let path = paths.network_settings_configuration();
    let mut settings = NetworkSettingsV1::load(&path)?;

    match args.as_slice() {
        [] | ["status"] => {
            println!(
                "{}",
                serde_json::to_string(&settings).map_err(|_| AslError::InvalidMessage)?
            );
            return Ok(());
        }
        ["scope", scope] => settings.address_scope = parse_scope(scope)?,
        ["listen", mode, tcp, quic] => {
            settings.listen_on_interfaces = parse_on_off(mode)?;
            settings.tcp_port = parse_port(tcp)?;
            settings.quic_port = parse_port(quic)?;
        }
        ["groups", mode] => settings.loopback_groups = parse_on_off(mode)?,
        ["peer", action, peer_id] => {
            let disconnected = match *action {
                "disconnect" => true,
                "reconnect" => false,
                _ => return Err(AslError::InvalidMessage),
            };
            settings.set_peer_disconnected(peer_id, disconnected)?;
            write_settings(&path, &settings)?;
            println!(
                "{}",
                serde_json::json!({
                    "peer_id": peer_id,
                    "auto_reconnect_paused": disconnected
                })
            );
            return Ok(());
        }
        ["seed-key", key] => settings.network_seed_public_key = Some((*key).to_owned()),
        ["seed-network", network] => {
            settings.network_seed_network_id = Some((*network).to_owned());
        }
        ["bootstrap", operation, address] => {
            let policy = settings.address_policy();
            mutate_address_list(
                &mut settings.bootstrap_multiaddrs,
                operation,
                address,
                policy,
            )?;
        }
        ["relay", operation, address] => {
            mutate_relay_list(&mut settings.relay_addresses, operation, address)?;
        }
        _ => return Err(AslError::InvalidMessage),
    }
    settings.validate()?;
    write_settings(&path, &settings)?;
    println!(
        "{}",
        serde_json::to_string(&settings).map_err(|_| AslError::InvalidMessage)?
    );
    Ok(())
}

fn configure_arguments(args: &[std::ffi::OsString]) -> Result<Vec<&str>, AslError> {
    let mut parsed = args
        .iter()
        .map(|arg| arg.to_str().ok_or(AslError::InvalidMessage))
        .collect::<Result<Vec<_>, _>>()?;
    if parsed.first() == Some(&"configure") {
        parsed.remove(0);
    }
    Ok(parsed)
}

fn write_settings(path: &std::path::Path, settings: &NetworkSettingsV1) -> Result<(), AslError> {
    settings.validate()?;
    fs::write(
        path,
        serde_json::to_vec_pretty(settings).map_err(|_| AslError::InvalidMessage)?,
    )?;
    Ok(())
}

fn parse_scope(value: &str) -> Result<NetworkAddressScopeV1, AslError> {
    match value {
        "loopback" => Ok(NetworkAddressScopeV1::LoopbackOnly),
        "lan" => Ok(NetworkAddressScopeV1::LanOnly),
        "internet" => Ok(NetworkAddressScopeV1::InternetOnly),
        "hybrid" => Ok(NetworkAddressScopeV1::Hybrid),
        "relay" => Ok(NetworkAddressScopeV1::RelayOnly),
        _ => Err(AslError::InvalidMessage),
    }
}

fn parse_on_off(value: &str) -> Result<bool, AslError> {
    match value {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err(AslError::InvalidMessage),
    }
}

fn parse_port(value: &str) -> Result<u16, AslError> {
    value
        .parse::<u16>()
        .ok()
        .filter(|port| *port > 0)
        .ok_or(AslError::InvalidMessage)
}

fn mutate_address_list(
    addresses: &mut Vec<String>,
    operation: &str,
    address: &str,
    policy: asl_net::address_policy::AddressPolicy,
) -> Result<(), AslError> {
    asl_net::transport::parse_bootstrap_multiaddr(address, policy)
        .map_err(|_| AslError::InvalidMessage)?;
    mutate_list(addresses, operation, address)
}

fn mutate_relay_list(
    addresses: &mut Vec<String>,
    operation: &str,
    address: &str,
) -> Result<(), AslError> {
    asl_net::relay::relay_endpoint_config(address).map_err(|_| AslError::InvalidMessage)?;
    mutate_list(addresses, operation, address)
}

fn mutate_list(
    addresses: &mut Vec<String>,
    operation: &str,
    address: &str,
) -> Result<(), AslError> {
    match operation {
        "add" if !addresses.iter().any(|item| item == address) => {
            addresses.push(address.to_owned());
        }
        "remove" => {
            addresses.retain(|item| item != address);
        }
        "add" => {}
        _ => return Err(AslError::InvalidMessage),
    }
    Ok(())
}

fn set_network_flag(
    mode: &OsStr,
    set: impl FnOnce(&AppPaths, asl_store::Store, bool) -> Result<(), AslError>,
) -> Result<(), AslError> {
    let enabled = match mode.to_str() {
        Some("on") => true,
        Some("off") => false,
        _ => return Err(AslError::InvalidMessage),
    };
    let home = PathBuf::from(env::var_os("ASL_HOME").ok_or(AslError::InvalidStorageRoot)?);
    let paths = AppPaths::open_existing(&home)?;
    let _pin = PinnedHome::open(paths.dos_root())?;
    set(
        &paths,
        open_store(&paths.state().join("asl.sqlite3"))?,
        enabled,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_authorization_preserves_custom_listener_ports() {
        let mut settings = NetworkSettingsV1 {
            address_scope: NetworkAddressScopeV1::LanOnly,
            listen_on_interfaces: false,
            tcp_port: 4901,
            quic_port: 4902,
            loopback_groups: false,
            ..NetworkSettingsV1::default()
        };

        assert!(apply_app_network_authorization(&mut settings, false));
        assert_eq!(settings.address_scope, NetworkAddressScopeV1::Hybrid);
        assert!(settings.listen_on_interfaces);
        assert!(settings.loopback_groups);
        assert!(settings.auto_connect_authorized);
        assert_eq!(settings.tcp_port, 4901);
        assert_eq!(settings.quic_port, 4902);
    }

    #[test]
    fn app_authorization_keeps_relay_only_profiles_outbound() {
        let mut settings = NetworkSettingsV1 {
            address_scope: NetworkAddressScopeV1::RelayOnly,
            tcp_port: 4901,
            quic_port: 4902,
            ..NetworkSettingsV1::default()
        };

        assert!(!apply_app_network_authorization(&mut settings, false));
        assert_eq!(settings.address_scope, NetworkAddressScopeV1::RelayOnly);
        assert!(settings.auto_connect_authorized);
        assert_eq!(settings.tcp_port, 4901);
        assert_eq!(settings.quic_port, 4902);
    }

    #[test]
    fn canonical_network_configure_prefix_is_accepted() {
        let args = ["configure", "listen", "on", "4101", "4102"]
            .into_iter()
            .map(std::ffi::OsString::from)
            .collect::<Vec<_>>();
        let parsed = configure_arguments(&args).unwrap();
        assert_eq!(parsed, ["listen", "on", "4101", "4102"]);
    }

    #[test]
    fn legacy_network_listen_arguments_are_unchanged() {
        let args = ["listen", "on", "4101", "4102"]
            .into_iter()
            .map(std::ffi::OsString::from)
            .collect::<Vec<_>>();
        let parsed = configure_arguments(&args).unwrap();
        assert_eq!(parsed, ["listen", "on", "4101", "4102"]);
    }
}
