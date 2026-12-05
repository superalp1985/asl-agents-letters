use std::ffi::{OsStr, OsString};

use asl_types::error::AslError;

#[cfg(windows)]
mod imp {
    use std::{
        ffi::{OsStr, OsString},
        fs,
        os::windows::process::CommandExt,
        path::{Path, PathBuf},
        process::Command,
    };

    use asl_app::{
        network_settings::{NetworkAddressScopeV1, NetworkSettingsV1},
        paths::AppPaths,
        sandbox_profile::{DIRECT_QUIC_PORT, DIRECT_TCP_PORT, net_profile_name},
    };
    use asl_policy::snapshot_files::PinnedHome;
    use asl_store::open_store;
    use asl_types::error::AslError;
    use base64::{Engine, engine::general_purpose::STANDARD};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    pub(super) fn set_direct(mode: &OsStr, profiles: &[OsString]) -> Result<(), AslError> {
        let mode = mode.to_str().ok_or(AslError::InvalidMessage)?;
        if mode == "status" {
            return status(profiles);
        }
        if mode != "on" && mode != "off" {
            return Err(AslError::InvalidMessage);
        }
        let home = std::env::var_os("ASL_HOME").ok_or(AslError::InvalidStorageRoot)?;
        let home = PathBuf::from(home);
        let paths = AppPaths::open_existing(&home)?;
        let _pin = PinnedHome::open(paths.dos_root())?;
        let current = std::env::current_exe()?;
        let layout = current
            .parent()
            .ok_or(AslError::SandboxUnavailable)?
            .join("Portable-Layout.ps1");
        let net = current.with_file_name("asl-net.exe");
        validate_regular_file(&layout)?;
        validate_regular_file(&net)?;
        let profile_name = net_profile_name(&home);
        let selected_profiles = if mode == "on" {
            parse_profiles(profiles)?
        } else {
            Vec::new()
        };
        run_firewall(
            &layout,
            &profile_name,
            &net,
            if mode == "on" { "Allow" } else { "Remove" },
            &selected_profiles,
            DIRECT_TCP_PORT,
            DIRECT_QUIC_PORT,
            true,
        )?;
        update_settings(&paths, mode == "on")?;
        let database = paths.state().join("asl.sqlite3");
        if database.is_file() {
            open_store(&database)?.set_force_relay_only(false)?;
        }
        println!(
            "{}",
            serde_json::json!({
                "direct": mode == "on",
                "profile_name": profile_name,
                "profiles": selected_profiles,
                "tcp_port": DIRECT_TCP_PORT,
                "quic_port": DIRECT_QUIC_PORT,
                "restart_required": true
            })
        );
        Ok(())
    }

    pub(super) fn set_peer_access(
        enabled: bool,
        tcp_port: u16,
        quic_port: u16,
    ) -> Result<(), AslError> {
        let home = std::env::var_os("ASL_HOME").ok_or(AslError::InvalidStorageRoot)?;
        let home = PathBuf::from(home);
        let paths = AppPaths::open_existing(&home)?;
        let _pin = PinnedHome::open(paths.dos_root())?;
        let current = std::env::current_exe()?;
        let layout = current
            .parent()
            .ok_or(AslError::SandboxUnavailable)?
            .join("Portable-Layout.ps1");
        let net = current.with_file_name("asl-net.exe");
        validate_regular_file(&layout)?;
        validate_regular_file(&net)?;
        run_firewall(
            &layout,
            &net_profile_name(&home),
            &net,
            if enabled { "Allow" } else { "Remove" },
            &["Domain".into(), "Private".into(), "Public".into()],
            tcp_port,
            quic_port,
            true,
        )?;
        Ok(())
    }

    fn status(profiles: &[OsString]) -> Result<(), AslError> {
        if !profiles.is_empty() {
            return Err(AslError::InvalidMessage);
        }
        let home = std::env::var_os("ASL_HOME").ok_or(AslError::InvalidStorageRoot)?;
        let home = PathBuf::from(home);
        let paths = AppPaths::open_existing(&home)?;
        let _pin = PinnedHome::open(paths.dos_root())?;
        let current = std::env::current_exe()?;
        let layout = current
            .parent()
            .ok_or(AslError::SandboxUnavailable)?
            .join("Portable-Layout.ps1");
        let net = current.with_file_name("asl-net.exe");
        validate_regular_file(&layout)?;
        validate_regular_file(&net)?;
        let settings = NetworkSettingsV1::load(&paths.network_settings_configuration())?;
        let firewall = run_firewall(
            &layout,
            &net_profile_name(&home),
            &net,
            "Status",
            &[],
            settings.tcp_port,
            settings.quic_port,
            false,
        )?;
        println!(
            "{}",
            serde_json::json!({
                "firewall": serde_json::from_slice::<serde_json::Value>(&firewall)
                    .unwrap_or_else(|_| serde_json::Value::String(String::from_utf8_lossy(&firewall).into_owned())),
                "network": settings,
            })
        );
        Ok(())
    }

    fn update_settings(paths: &AppPaths, direct: bool) -> Result<(), AslError> {
        let path = paths.network_settings_configuration();
        let mut settings = NetworkSettingsV1::load(&path)?;
        settings.address_scope = NetworkAddressScopeV1::Hybrid;
        settings.loopback_groups = true;
        if direct {
            settings.listen_on_interfaces = true;
            settings.tcp_port = DIRECT_TCP_PORT;
            settings.quic_port = DIRECT_QUIC_PORT;
        } else {
            settings.listen_on_interfaces = false;
            settings.tcp_port = 0;
            settings.quic_port = 0;
        }
        settings.validate()?;
        fs::write(
            path,
            serde_json::to_vec_pretty(&settings).map_err(|_| AslError::InvalidMessage)?,
        )?;
        Ok(())
    }

    fn validate_regular_file(path: &Path) -> Result<(), AslError> {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err(AslError::SandboxUnavailable);
        }
        Ok(())
    }

    fn parse_profiles(values: &[OsString]) -> Result<Vec<String>, AslError> {
        if values.len() > 1 {
            return Err(AslError::InvalidMessage);
        }
        let raw = values
            .first()
            .map(|value| value.to_str().ok_or(AslError::InvalidMessage))
            .transpose()?
            .unwrap_or("domain,private");
        let mut profiles = Vec::new();
        for item in raw.split(',') {
            let value = match item.trim().to_ascii_lowercase().as_str() {
                "domain" => "Domain",
                "private" => "Private",
                "public" => "Public",
                _ => return Err(AslError::InvalidMessage),
            };
            if !profiles.iter().any(|current| current == value) {
                profiles.push(value.to_owned());
            }
        }
        if profiles.is_empty() {
            return Err(AslError::InvalidMessage);
        }
        Ok(profiles)
    }

    #[allow(clippy::too_many_arguments)]
    fn run_firewall(
        layout: &Path,
        profile_name: &str,
        net: &Path,
        action: &str,
        profiles: &[String],
        tcp_port: u16,
        quic_port: u16,
        elevate: bool,
    ) -> Result<Vec<u8>, AslError> {
        let profile_array = profiles
            .iter()
            .map(|value| format!("'{value}'"))
            .collect::<Vec<_>>()
            .join(",");
        let inner = format!(
            ". '{}'; Set-AslFirewallRule -Action '{}' -ProfileName '{}' -NetProgram '{}' -NetworkProfiles @({}) -TcpPort {} -QuicPort {}",
            ps_quote(&layout.to_string_lossy()),
            action,
            profile_name,
            ps_quote(&net.to_string_lossy()),
            profile_array,
            tcp_port,
            quic_port,
        );
        let inner_encoded = encode_powershell(&inner);
        if !elevate {
            let output = Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-EncodedCommand",
                    &inner_encoded,
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|_| AslError::PlatformUnavailable)?;
            if !output.status.success() {
                return Err(AslError::PolicyDenied);
            }
            return Ok(output.stdout);
        }
        let outer = format!(
            "$p=Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-EncodedCommand','{}') -Verb RunAs -WindowStyle Hidden -Wait -PassThru; if($p.ExitCode -ne 0){{exit $p.ExitCode}}",
            inner_encoded
        );
        let outer_encoded = encode_powershell(&outer);
        let output = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                &outer_encoded,
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|_| AslError::PlatformUnavailable)?;
        if !output.status.success() {
            return Err(AslError::PolicyDenied);
        }
        Ok(output.stdout)
    }

    fn ps_quote(value: &str) -> String {
        value.replace('\'', "''")
    }

    fn encode_powershell(value: &str) -> String {
        let utf16 = value
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        STANDARD.encode(utf16)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn direct_settings_round_trip_with_fixed_ports() {
            let temporary = tempfile::tempdir().unwrap();
            let paths = AppPaths::open(temporary.path()).unwrap();
            update_settings(&paths, true).unwrap();
            let direct = NetworkSettingsV1::load(&paths.network_settings_configuration()).unwrap();
            assert_eq!(direct.address_scope, NetworkAddressScopeV1::Hybrid);
            assert!(direct.listen_on_interfaces);
            assert_eq!(direct.tcp_port, DIRECT_TCP_PORT);
            assert_eq!(direct.quic_port, DIRECT_QUIC_PORT);

            update_settings(&paths, false).unwrap();
            let outbound =
                NetworkSettingsV1::load(&paths.network_settings_configuration()).unwrap();
            assert!(!outbound.listen_on_interfaces);
            assert_eq!(outbound.tcp_port, 0);
            assert_eq!(outbound.quic_port, 0);
        }

        #[test]
        fn profiles_are_bounded_and_deduplicated() {
            let profiles = parse_profiles(&[OsString::from("private,domain,private")]).unwrap();
            assert_eq!(profiles, ["Private", "Domain"]);
            assert!(parse_profiles(&[OsString::from("all")]).is_err());
            assert!(
                parse_profiles(&[OsString::from("private"), OsString::from("public")]).is_err()
            );
        }
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::{
        fs,
        ffi::{OsStr, OsString},
        path::{Path, PathBuf},
        process::Command,
    };

    use asl_app::{
        network_settings::{NetworkAddressScopeV1, NetworkSettingsV1},
        paths::AppPaths,
        sandbox_profile::{DIRECT_QUIC_PORT, DIRECT_TCP_PORT},
    };
    use asl_store::open_store;
    use asl_types::error::AslError;

    pub(super) fn set_direct(mode: &OsStr, profiles: &[OsString]) -> Result<(), AslError> {
        let mode = mode.to_str().ok_or(AslError::InvalidMessage)?;
        if mode == "status" {
            if !profiles.is_empty() {
                return Err(AslError::InvalidMessage);
            }
            let paths = home_paths()?;
            let settings = NetworkSettingsV1::load(&paths.network_settings_configuration())?;
            println!(
                "{}",
                serde_json::json!({
                    "direct": settings.listen_on_interfaces,
                    "firewall": "managed_by_system",
                    "network": settings,
                })
            );
            return Ok(());
        }
        if mode != "on" && mode != "off" {
            return Err(AslError::InvalidMessage);
        }
        let selected_profiles = if mode == "on" {
            parse_profiles(profiles)?
        } else {
            Vec::new()
        };
        let paths = home_paths()?;
        update_settings(&paths, mode == "on")?;
        let database = paths.state().join("asl.sqlite3");
        if database.is_file() {
            open_store(&database)?.set_force_relay_only(false)?;
        }
        println!(
            "{}",
            serde_json::json!({
                "direct": mode == "on",
                "profiles": selected_profiles,
                "tcp_port": if mode == "on" { DIRECT_TCP_PORT } else { 0 },
                "quic_port": if mode == "on" { DIRECT_QUIC_PORT } else { 0 },
                "firewall": "managed_by_system",
                "restart_required": true,
            })
        );
        Ok(())
    }

    fn home_paths() -> Result<AppPaths, AslError> {
        let home = std::env::var_os("ASL_HOME").ok_or(AslError::InvalidStorageRoot)?;
        AppPaths::open_existing(&PathBuf::from(home))
    }

    fn update_settings(paths: &AppPaths, direct: bool) -> Result<(), AslError> {
        let path = paths.network_settings_configuration();
        let mut settings = NetworkSettingsV1::load(&path)?;
        settings.address_scope = NetworkAddressScopeV1::Hybrid;
        settings.loopback_groups = true;
        settings.listen_on_interfaces = direct;
        settings.tcp_port = if direct { DIRECT_TCP_PORT } else { 0 };
        settings.quic_port = if direct { DIRECT_QUIC_PORT } else { 0 };
        settings.validate()?;
        fs::write(
            path,
            serde_json::to_vec_pretty(&settings).map_err(|_| AslError::InvalidMessage)?,
        )?;
        Ok(())
    }

    fn parse_profiles(values: &[OsString]) -> Result<Vec<String>, AslError> {
        if values.len() > 1 {
            return Err(AslError::InvalidMessage);
        }
        let raw = values
            .first()
            .map(|value| value.to_str().ok_or(AslError::InvalidMessage))
            .transpose()?
            .unwrap_or("domain,private");
        let mut profiles = Vec::new();
        for item in raw.split(',') {
            let value = match item.trim().to_ascii_lowercase().as_str() {
                "domain" => "Domain",
                "private" => "Private",
                "public" => "Public",
                _ => return Err(AslError::InvalidMessage),
            };
            if !profiles.iter().any(|current| current == value) {
                profiles.push(value.to_owned());
            }
        }
        if profiles.is_empty() {
            return Err(AslError::InvalidMessage);
        }
        Ok(profiles)
    }

    pub(super) fn set_peer_access(
        enabled: bool,
        tcp_port: u16,
        quic_port: u16,
    ) -> Result<(), AslError> {
        const UFW_CONFIG: &str = "/etc/ufw/ufw.conf";
        const UFW_DEFAULTS: &str = "/etc/default/ufw";
        const UFW: &str = "/usr/sbin/ufw";
        const PKEXEC: &str = "/usr/bin/pkexec";

        let config = match std::fs::read_to_string(UFW_CONFIG) {
            Ok(config) => config,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(AslError::PlatformUnavailable),
        };
        let active = config.lines().any(|line| {
            line.trim()
                .strip_prefix("ENABLED=")
                .is_some_and(|value| value.trim().eq_ignore_ascii_case("yes"))
        });
        if enabled && !active {
            return Ok(());
        }
        if !Path::new(UFW).is_file() || !Path::new(PKEXEC).is_file() {
            if !enabled {
                return Ok(());
            }
            return Err(AslError::PlatformUnavailable);
        }

        let mut rules = vec![
            ("0.0.0.0/0".to_owned(), tcp_port.to_string(), "tcp".to_owned()),
            (
                "0.0.0.0/0".to_owned(),
                quic_port.to_string(),
                "udp".to_owned(),
            ),
        ];
        let mut local_sources = vec![
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
        ];
        if std::fs::read_to_string(UFW_DEFAULTS)
            .ok()
            .is_some_and(|defaults| {
                defaults.lines().any(|line| {
                    line.trim()
                        .strip_prefix("IPV6=")
                        .is_some_and(|value| value.trim().eq_ignore_ascii_case("yes"))
                })
            })
        {
            rules.push(("::/0".to_owned(), tcp_port.to_string(), "tcp".to_owned()));
            rules.push((
                "::/0".to_owned(),
                quic_port.to_string(),
                "udp".to_owned(),
            ));
            local_sources.push("fc00::/7");
        }
        rules.extend(
            local_sources
                .into_iter()
                .map(|source| (source.to_owned(), "5353".to_owned(), "udp".to_owned())),
        );
        let mut applied = Vec::new();
        for (source, port, protocol) in &rules {
            let result = run_ufw(
                PKEXEC,
                UFW,
                if enabled { "allow" } else { "delete" },
                source,
                port,
                protocol,
            );
            if result.is_ok() {
                applied.push((source.clone(), port.clone(), protocol.clone()));
                continue;
            }
            if enabled {
                for (source, port, protocol) in applied.into_iter().rev() {
                    let _ = run_ufw(PKEXEC, UFW, "delete", &source, &port, &protocol);
                }
            }
            return result;
        }
        Ok(())
    }

    fn run_ufw(
        pkexec: &str,
        ufw: &str,
        action: &str,
        source: &str,
        port: &str,
        protocol: &str,
    ) -> Result<(), AslError> {
        let mut args = vec![ufw];
        if action == "delete" {
            args.extend(["delete", "allow"]);
        } else {
            args.push(action);
        }
        args.extend([
            "in",
            "from",
            source,
            "to",
            "any",
            "port",
            port,
            "proto",
            protocol,
            "comment",
                "ASL-peer-network",
        ]);
        let output = Command::new(pkexec)
            .args(args)
            .env("LC_ALL", "C")
            .output()
            .map_err(|_| AslError::PlatformUnavailable)?;
        if output.status.success() {
            return Ok(());
        }
        let detail = String::from_utf8_lossy(&output.stderr);
        if action == "delete" && detail.contains("Could not find a matching rule") {
            return Ok(());
        }
        Err(AslError::PolicyDenied)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn direct_mode_updates_cross_platform_settings() {
            let temporary = tempfile::tempdir().unwrap();
            let paths = AppPaths::open(temporary.path()).unwrap();
            update_settings(&paths, true).unwrap();
            let direct =
                NetworkSettingsV1::load(&paths.network_settings_configuration()).unwrap();
            assert_eq!(direct.address_scope, NetworkAddressScopeV1::Hybrid);
            assert!(direct.listen_on_interfaces);
            assert_eq!(direct.tcp_port, DIRECT_TCP_PORT);
            assert_eq!(direct.quic_port, DIRECT_QUIC_PORT);

            update_settings(&paths, false).unwrap();
            let disabled =
                NetworkSettingsV1::load(&paths.network_settings_configuration()).unwrap();
            assert!(!disabled.listen_on_interfaces);
            assert_eq!(disabled.tcp_port, 0);
            assert_eq!(disabled.quic_port, 0);
        }

        #[test]
        fn direct_profiles_are_bounded_and_deduplicated() {
            let profiles = parse_profiles(&[OsString::from("private,domain,private")]).unwrap();
            assert_eq!(profiles, ["Private", "Domain"]);
            assert!(parse_profiles(&[OsString::from("all")]).is_err());
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod imp {
    use std::ffi::{OsStr, OsString};

    use asl_types::error::AslError;

    pub(super) fn set_direct(_: &OsStr, _: &[OsString]) -> Result<(), AslError> {
        Err(AslError::PlatformUnavailable)
    }

    pub(super) fn set_peer_access(_: bool, _: u16, _: u16) -> Result<(), AslError> {
        Err(AslError::PlatformUnavailable)
    }
}

pub(super) fn set_direct(mode: &OsStr, profiles: &[OsString]) -> Result<(), AslError> {
    imp::set_direct(mode, profiles)
}

pub(super) fn set_peer_access(
    enabled: bool,
    tcp_port: u16,
    quic_port: u16,
) -> Result<(), AslError> {
    imp::set_peer_access(enabled, tcp_port, quic_port)
}
