#[path = "asl-core/access_control.rs"]
mod access_control;
#[path = "asl-core/act_history_control.rs"]
mod act_history_control;
#[path = "asl-core/avatar_control.rs"]
mod avatar_control;
#[path = "asl-core/bindings_control.rs"]
mod bindings_control;
#[path = "asl-core/checkpoint_control.rs"]
mod checkpoint_control;
#[path = "asl-core/contact_invite_control.rs"]
mod contact_invite_control;
#[path = "asl-core/download_control.rs"]
mod download_control;
#[path = "asl-core/firewall_control.rs"]
mod firewall_control;
#[path = "asl-core/group_admin.rs"]
mod group_admin;
#[path = "asl-core/group_control.rs"]
mod group_control;
#[path = "asl-core/identity_registration_control.rs"]
mod identity_registration_control;
#[path = "asl-core/migration_control.rs"]
mod migration_control;
#[path = "asl-core/network_control.rs"]
mod network_control;
#[path = "asl-core/profile_control.rs"]
mod profile_control;
#[path = "asl-core/provider_control.rs"]
mod provider_control;
#[path = "asl-core/retention_control.rs"]
mod retention_control;
#[path = "asl-core/upload_control.rs"]
mod upload_control;

use std::path::PathBuf;

fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let (home, args) = split_profile_argument(args);
    if let Some(home) = home {
        let home = PathBuf::from(home);
        let home = asl_app::paths::canonicalize_existing_root(&home).unwrap_or(home);
        asl_policy::set_startup_environment("ASL_HOME", home);
    }
    asl_app::logging::startup("core", serde_json::json!({"role": "core"}));
    let result = match args.as_slice() {
        [flag] if flag == "--help" || flag == "-h" => {
            println!(
                "ASL Core {}\n\nUsage:\n  asl-core [--data-directory <dir>]\n  asl-core --initialize-profile [--json|--text]\n  asl-core --identity-registration <onboard|status|setup-status>\n  asl-core --migration <status|complete|export|import-new|...>\n  asl-core --network <enable|disable|start|stop|report|status|authorize|direct|...>\n  asl-core --contact-invites <create|create-pake|list|import|prompts|approve|reject|revoke>\n  asl-core --asl-role=net\n  asl-core --help\n\n--home is accepted as an alias for --data-directory. ASL_HOME remains the\ncanonical environment variable for child processes.",
                env!("CARGO_PKG_VERSION")
            );
            Ok(())
        }
        [flag] if flag == "--version" => {
            println!("{}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        [flag, output] if flag == "--initialize-profile" && output == "--json" => {
            asl_app::profile_setup::initialize_core_profile(true)
        }
        [flag, output] if flag == "--initialize-profile" && output == "--text" => {
            asl_app::profile_setup::initialize_core_profile(false)
        }
        [flag, network_identity, onboarding] if flag == "--validate-network-configuration" => {
            use std::path::Path;
            asl_app::profile_setup::validate_network_configuration_assets(
                Path::new(network_identity),
                Path::new(onboarding),
            )
        }
        [flag, seed_file, public_key, network_id] if flag == "--validate-network-seeds" => (|| {
            use std::{
                fs,
                path::Path,
                time::{SystemTime, UNIX_EPOCH},
            };
            let public_key = public_key
                .to_str()
                .ok_or(asl_types::error::AslError::InvalidMessage)?;
            let network_id = network_id
                .to_str()
                .ok_or(asl_types::error::AslError::InvalidMessage)?;
            let bytes = fs::read(Path::new(seed_file))?;
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| asl_types::error::AslError::ExpiredMessage)?
                .as_millis()
                .try_into()
                .map_err(|_| asl_types::error::AslError::InvalidMessage)?;
            asl_app::network_settings::NetworkSettingsV1::validate_release_seed_set(
                &bytes, public_key, network_id, now_ms,
            )?;
            println!("Signed network seeds match the runtime parser and release policy.");
            Ok(())
        })(
        ),
        [flag] if flag == "--initialize-profile" => {
            asl_app::profile_setup::initialize_core_profile(false)
        }
        [] => run_supervisor_with_firewall(),
        [flag] if flag == "--asl-role=net" => asl_app::ipc::run_net_child(),
        [flag, mode] if flag == "--direct-inbound" => mode
            .to_str()
            .ok_or(asl_types::error::AslError::InvalidMessage)
            .and_then(asl_app::supervisor::set_direct_inbound_from_environment),
        [flag, args @ ..] if flag == "--downloads" => download_control::run(args),
        [flag, args @ ..] if flag == "--access" => access_control::run(args),
        [flag, args @ ..] if flag == "--act-history" => act_history_control::run(args),
        [flag, args @ ..] if flag == "--avatar" => avatar_control::run(args),
        [flag, args @ ..] if flag == "--bindings" => bindings_control::run(args),
        [flag, args @ ..] if flag == "--contact-invites" => contact_invite_control::run(args),
        [flag, args @ ..] if flag == "--checkpoint" => checkpoint_control::run(args),
        [flag, args @ ..] if flag == "--profile" => profile_control::run(args),
        [flag, args @ ..] if flag == "--identity-registration" => {
            identity_registration_control::run(args)
        }
        [flag, args @ ..] if flag == "--uploads" => upload_control::run(args),
        [flag, args @ ..] if flag == "--providers" => provider_control::run(args),
        [flag, destination] if flag == "--diagnostics" => export_diagnostics(destination),
        [flag, key, manifest, signature, package] if flag == "--verify-update" => {
            use std::path::Path;
            asl_app::update::verify_local_package(
                Path::new(key),
                Path::new(manifest),
                Path::new(signature),
                Path::new(package),
            )
            .map(|version| println!("{version}"))
        }
        [flag, key, manifest, signature, package, installed]
            if flag == "--verify-update-receipt" =>
        {
            use std::path::Path;
            installed
                .to_str()
                .ok_or(asl_types::error::AslError::InvalidMessage)
                .and_then(|installed| {
                    asl_app::update::verify_local_receipt(
                        Path::new(key),
                        Path::new(manifest),
                        Path::new(signature),
                        Path::new(package),
                        installed,
                    )
                })
                .and_then(|receipt| {
                    println!(
                        "{}",
                        serde_json::to_string(&receipt).map_err(std::io::Error::other)?
                    );
                    Ok(())
                })
        }
        [flag, args @ ..] if flag == "--migration" => migration_control::run(args),
        [flag, kind, days] if flag == "--retention" => retention_control::set_days(kind, days),
        [flag, key, mode] if flag == "--network" && key == "relay-only" => {
            network_control::set_relay_only(mode)
        }
        [flag, key, mode] if flag == "--network" && key == "pause" => {
            network_control::set_pause(mode)
        }
        [flag, key] if flag == "--network" && key == "enable" => (|| {
            network_control::authorize(std::ffi::OsStr::new("on"), false)?;
            network_control::set_pause(std::ffi::OsStr::new("off"))
        })(),
        [flag, key] if flag == "--network" && key == "disable" => (|| {
            network_control::set_pause(std::ffi::OsStr::new("on"))?;
            network_control::authorize(std::ffi::OsStr::new("off"), false)
        })(),
        [flag, key] if flag == "--network" && key == "start" => network_control::start(),
        [flag, key] if flag == "--network" && key == "stop" => network_control::stop(),
        [flag, key] if flag == "--network" && key == "report" => network_control::report(),
        [flag, key, mode] if flag == "--network" && key == "authorize" => {
            network_control::authorize(mode, false)
        }
        [flag, key, mode, onboard] if flag == "--network" && key == "authorize" => {
            if onboard != "--onboard" {
                Err(asl_types::error::AslError::InvalidMessage)
            } else {
                network_control::authorize(mode, true)
            }
        }
        [flag, key, mode, profiles @ ..] if flag == "--network" && key == "direct" => {
            firewall_control::set_direct(mode, profiles)
        }
        [flag, args @ ..] if flag == "--network" => network_control::configure(args),
        [flag, field, value] if flag == "--group-inbound" => {
            group_control::set_inbound(field, value)
        }
        [flag, args @ ..] if flag == "--group-admin" => group_admin::run(args),
        [flag, args @ ..] if flag == "--group-invites" => group_control::review(args),
        [flag] if flag == "--groups" => group_control::run(),
        _ => Err(asl_types::error::AslError::InvalidMessage),
    };
    if let Err(error) = result {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

fn export_diagnostics(destination: &std::ffi::OsStr) -> Result<(), asl_types::error::AslError> {
    let root =
        std::env::var_os("ASL_HOME").ok_or(asl_types::error::AslError::InvalidStorageRoot)?;
    let paths = asl_app::paths::AppPaths::open_existing(std::path::Path::new(&root))?;
    asl_app::diagnostics::export(&paths, std::path::Path::new(destination))
}

fn run_supervisor_with_firewall() -> Result<(), asl_types::error::AslError> {
    let home =
        std::env::var_os("ASL_HOME").ok_or(asl_types::error::AslError::InvalidStorageRoot)?;
    let paths = asl_app::paths::AppPaths::open_existing(std::path::Path::new(&home))?;
    let settings = asl_app::network_settings::NetworkSettingsV1::load(
        &paths.network_settings_configuration(),
    )?;
    if settings.auto_connect_authorized && settings.listen_on_interfaces {
        firewall_control::set_peer_access(true, settings.tcp_port, settings.quic_port)?;
    }
    asl_app::supervisor::run_from_environment()
}

fn split_profile_argument(
    mut args: Vec<std::ffi::OsString>,
) -> (Option<std::ffi::OsString>, Vec<std::ffi::OsString>) {
    let mut home = None;
    let mut index = 0;
    while index < args.len() {
        let Some(flag) = args[index].to_str() else {
            index += 1;
            continue;
        };
        if matches!(flag, "--data-directory" | "--home") && index + 1 < args.len() {
            home = Some(args.remove(index + 1));
            args.remove(index);
            continue;
        }
        index += 1;
    }
    (home, args)
}
