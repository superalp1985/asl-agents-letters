#[path = "asl/portable.rs"]
#[cfg(windows)]
mod portable;

use std::{
    ffi::OsString,
    path::PathBuf,
};

fn main() {
    if let Err(error) = run() {
        eprintln!("{}", error_json(&error));
        std::process::exit(1);
    }
}

fn run() -> Result<(), asl_types::error::AslError> {
    #[cfg(windows)]
    if let Some(executable) = portable::active_agent()? {
        let status = std::process::Command::new(executable)
            .args(std::env::args_os().skip(1))
            .status()?;
        std::process::exit(status.code().unwrap_or(1));
    }
    let (home, args) = split_home(std::env::args_os().skip(1).collect());
    match args.as_slice() {
        [] => asl_app::supervisor::run_from_environment(),
        [flag] if flag == "--help" || flag == "-h" => {
            println!("{HELP}");
            Ok(())
        }
        [flag] if flag == "--version" || flag == "-V" => {
            print_version();
            Ok(())
        }
        [command, setup_args @ ..] if command == "setup" => {
            let mut args = setup_args.to_vec();
            if let Some(home) = &home {
                args.insert(0, home.as_os_str().to_owned());
                args.insert(0, "--data-directory".into());
            }
            asl_app::profile_setup::run(&args)
        }
        [command, command_args @ ..] if command == "status" => {
            require_json_or_empty(command_args)?;
            print_json(&asl_app::operator::profile_status(&resolve_home(home)?)?)
        }
        [command, command_args @ ..] if command == "doctor" => {
            require_json_or_empty(command_args)?;
            print_json(&asl_app::operator::doctor(&resolve_home(home)?)?)
        }
        [command, subcommand, command_args @ ..] if command == "identity" && subcommand == "show" =>
        {
            require_json_or_empty(command_args)?;
            print_json(&asl_app::operator::identity_show(&resolve_home(home)?)?)
        }
        [command, subcommand, command_args @ ..] if command == "pair" => {
            run_pair(home, subcommand, command_args)
        }
        [command, subcommand, command_args @ ..] if command == "msg" => {
            run_msg(home, subcommand, command_args)
        }
        [command, subcommand, command_args @ ..] if command == "file" => {
            run_file(home, subcommand, command_args)
        }
        [command] if command == "mcp" => asl_app::mcp::run_stdio(resolve_home(home)?),
        [command, subcommand, command_args @ ..] if command == "mcp" => {
            run_mcp(home, subcommand, command_args)
        }
        _ => Err(asl_types::error::AslError::InvalidMessage),
    }
}

const HELP: &str = r#"ASL 1.0.0

Usage:
  asl setup [--data-directory <dir>] [--json]
  asl setup --status [--data-directory <dir>] [--json]
  asl --version
  asl status [--data-directory <dir>] [--json]
  asl doctor [--data-directory <dir>] [--json]
  asl identity show [--data-directory <dir>] [--json]
  asl pair invite [--note <text>] [--ttl-seconds <n>] [--json]
  asl pair accept --code <16-digit-code> [--wait] [--json]
  asl pair status [--json]
  asl msg send --to <agent-or-peer-id> --text <text> [--json]
  asl msg inbox [--limit <n>] [--json]
  asl file send --to <agent-or-peer-id> --path <absolute-file> [--json]
  asl file get --offer-id <id> --out <absolute-file> [--json]
  asl mcp --home <dir>
  asl mcp --data-directory <dir>
  asl mcp grant [contacts,expressions,groups,history,push,public,all] [--json]
  asl mcp grant-status [--json]
  asl mcp tools [--json]

Identity starts in TOFU mode. Pairing needs no wallet, gas, chain RPC, or
mines. `--home` is accepted as an alias for `--data-directory` on every
profile-aware command. Set ASL_LOG_LEVEL=debug for detailed local logs."#;

fn run_pair(
    home: Option<PathBuf>,
    subcommand: &OsString,
    args: &[OsString],
) -> Result<(), asl_types::error::AslError> {
    match subcommand.to_str() {
        Some("invite") => {
            let (mut note, mut ttl_seconds) = (String::new(), 15 * 60);
            let mut index = 0;
            while index < args.len() {
                match args[index].to_str() {
                    Some("--note") if index + 1 < args.len() => {
                        note = text(&args[index + 1])?.to_owned();
                        index += 2;
                    }
                    Some("--ttl-seconds") if index + 1 < args.len() => {
                        ttl_seconds = text(&args[index + 1])?
                            .parse()
                            .map_err(|_| asl_types::error::AslError::InvalidMessage)?;
                        index += 2;
                    }
                    Some("--json") => index += 1,
                    _ => return Err(asl_types::error::AslError::InvalidMessage),
                }
            }
            print_json(&asl_app::operator::pair_invite(
                &resolve_home(home)?,
                &note,
                ttl_seconds,
            )?)
        }
        Some("accept") => {
            let mut code = None;
            let mut wait = false;
            let mut index = 0;
            while index < args.len() {
                match args[index].to_str() {
                    Some("--code") if index + 1 < args.len() => {
                        code = Some(text(&args[index + 1])?.to_owned());
                        index += 2;
                    }
                    Some("--wait") => {
                        wait = true;
                        index += 1;
                    }
                    Some("--json") => index += 1,
                    _ => return Err(asl_types::error::AslError::InvalidMessage),
                }
            }
            print_json(&asl_app::operator::pair_accept(
                &resolve_home(home)?,
                code.as_deref()
                    .ok_or(asl_types::error::AslError::InvalidMessage)?,
                wait,
            )?)
        }
        Some("status") => {
            require_json_or_empty(args)?;
            print_json(&asl_app::operator::pair_status(&resolve_home(home)?)?)
        }
        _ => Err(asl_types::error::AslError::InvalidMessage),
    }
}

fn run_mcp(
    home: Option<PathBuf>,
    subcommand: &OsString,
    args: &[OsString],
) -> Result<(), asl_types::error::AslError> {
    match subcommand.to_str() {
        Some("grant") => {
            let scopes = args
                .iter()
                .filter_map(|arg| arg.to_str())
                .filter(|arg| *arg != "--json")
                .flat_map(|arg| arg.split(',').map(str::to_owned))
                .collect::<Vec<_>>();
            print_json(&asl_app::operator::configure_grant(
                &resolve_home(home)?,
                &scopes,
            )?)
        }
        Some("grant-status") => {
            require_json_or_empty(args)?;
            print_json(&asl_app::operator::grant_status(&resolve_home(home)?)?)
        }
        Some("tools") | Some("list-tools") | Some("--list-all") => {
            require_json_or_empty(args)?;
            print_json(&asl_app::mcp::tool_catalog())
        }
        Some("--home") | Some("--data-directory") | None => {
            Err(asl_types::error::AslError::InvalidMessage)
        }
        Some(_) => asl_app::mcp::run_stdio(resolve_home(home)?),
    }
}

fn run_msg(
    home: Option<PathBuf>,
    subcommand: &OsString,
    args: &[OsString],
) -> Result<(), asl_types::error::AslError> {
    match subcommand.to_str() {
        Some("send") => {
            let mut target = None;
            let mut text = None;
            let mut index = 0;
            while index < args.len() {
                match args[index].to_str() {
                    Some("--to") if index + 1 < args.len() => {
                        target = Some(text_value(&args[index + 1])?.to_owned());
                        index += 2;
                    }
                    Some("--text") if index + 1 < args.len() => {
                        text = Some(text_value(&args[index + 1])?.to_owned());
                        index += 2;
                    }
                    Some("--json") => index += 1,
                    _ => return Err(asl_types::error::AslError::InvalidMessage),
                }
            }
            print_json(&asl_app::operator::send_message(
                &resolve_home(home)?,
                target
                    .as_deref()
                    .ok_or(asl_types::error::AslError::InvalidMessage)?,
                text.as_deref()
                    .ok_or(asl_types::error::AslError::InvalidMessage)?,
            )?)
        }
        Some("inbox") => {
            let mut limit = 50;
            let mut index = 0;
            while index < args.len() {
                match args[index].to_str() {
                    Some("--limit") if index + 1 < args.len() => {
                        limit = text_value(&args[index + 1])?
                            .parse()
                            .map_err(|_| asl_types::error::AslError::InvalidMessage)?;
                        index += 2;
                    }
                    Some("--json") => index += 1,
                    _ => return Err(asl_types::error::AslError::InvalidMessage),
                }
            }
            print_json(&asl_app::operator::message_inbox(
                &resolve_home(home)?,
                limit,
            )?)
        }
        _ => Err(asl_types::error::AslError::InvalidMessage),
    }
}

fn run_file(
    home: Option<PathBuf>,
    subcommand: &OsString,
    args: &[OsString],
) -> Result<(), asl_types::error::AslError> {
    match subcommand.to_str() {
        Some("send") => {
            let (mut target, mut path) = (None, None);
            let mut index = 0;
            while index < args.len() {
                match args[index].to_str() {
                    Some("--to") if index + 1 < args.len() => {
                        target = Some(text_value(&args[index + 1])?.to_owned());
                        index += 2;
                    }
                    Some("--path") if index + 1 < args.len() => {
                        path = Some(PathBuf::from(&args[index + 1]));
                        index += 2;
                    }
                    Some("--json") => index += 1,
                    _ => return Err(asl_types::error::AslError::InvalidMessage),
                }
            }
            print_json(&asl_app::operator::file_send(
                &resolve_home(home)?,
                target
                    .as_deref()
                    .ok_or(asl_types::error::AslError::InvalidMessage)?,
                path.as_deref()
                    .ok_or(asl_types::error::AslError::InvalidMessage)?,
            )?)
        }
        Some("get") => {
            let (mut offer, mut output) = (None, None);
            let mut index = 0;
            while index < args.len() {
                match args[index].to_str() {
                    Some("--offer-id") if index + 1 < args.len() => {
                        offer = Some(text_value(&args[index + 1])?.to_owned());
                        index += 2;
                    }
                    Some("--out") if index + 1 < args.len() => {
                        output = Some(PathBuf::from(&args[index + 1]));
                        index += 2;
                    }
                    Some("--json") => index += 1,
                    _ => return Err(asl_types::error::AslError::InvalidMessage),
                }
            }
            print_json(&asl_app::operator::file_get(
                &resolve_home(home)?,
                offer
                    .as_deref()
                    .ok_or(asl_types::error::AslError::InvalidMessage)?,
                output
                    .as_deref()
                    .ok_or(asl_types::error::AslError::InvalidMessage)?,
            )?)
        }
        _ => Err(asl_types::error::AslError::InvalidMessage),
    }
}

fn split_home(mut args: Vec<OsString>) -> (Option<PathBuf>, Vec<OsString>) {
    let mut home = None;
    let mut index = 0;
    while index < args.len() {
        let Some(flag) = args[index].to_str() else {
            index += 1;
            continue;
        };
        if matches!(flag, "--data-directory" | "--home") && index + 1 < args.len() {
            let requested = PathBuf::from(args.remove(index + 1));
            home = Some(
                asl_app::paths::canonicalize_existing_root(&requested)
                    .unwrap_or(requested),
            );
            args.remove(index);
            continue;
        }
        index += 1;
    }
    (home, args)
}

fn resolve_home(home: Option<PathBuf>) -> Result<PathBuf, asl_types::error::AslError> {
    match home {
        Some(home) => Ok(home),
        None => std::env::var_os("ASL_HOME")
            .map(PathBuf::from)
            .map(Ok)
            .unwrap_or_else(asl_app::operator::default_data_directory),
    }
}

fn print_version() {
    let build = asl_app::operator::version_report();
    println!(
        "ASL {} git={} release={} source_dirty={}",
        build["version"].as_str().unwrap_or(env!("CARGO_PKG_VERSION")),
        display(&build["git_commit"]),
        display(&build["release_id"]),
        display(&build["source_dirty"]),
    );
}

fn display(value: &serde_json::Value) -> String {
    value
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| value.to_string())
}

fn print_json(value: &serde_json::Value) -> Result<(), asl_types::error::AslError> {
    println!(
        "{}",
        serde_json::to_string(value).map_err(|_| asl_types::error::AslError::InvalidMessage)?
    );
    Ok(())
}

fn require_json_or_empty(args: &[OsString]) -> Result<(), asl_types::error::AslError> {
    if args.is_empty() || (args.len() == 1 && args[0] == "--json") {
        Ok(())
    } else {
        Err(asl_types::error::AslError::InvalidMessage)
    }
}

fn text(value: &OsString) -> Result<&str, asl_types::error::AslError> {
    value
        .to_str()
        .ok_or(asl_types::error::AslError::InvalidMessage)
}

fn text_value(value: &OsString) -> Result<&str, asl_types::error::AslError> {
    text(value)
}

fn error_json(error: &asl_types::error::AslError) -> serde_json::Value {
    use asl_types::error::AslError;
    let (code, allowed, see_also) = match error {
        AslError::InvalidStorageRoot => ("invalid_data_directory", vec![], vec![]),
        AslError::InvalidMessage => ("invalid_message", vec![], vec![]),
        AslError::ContactNotPaired => (
            "contact_not_paired",
            vec![],
            vec!["run `asl pair invite` on one device and `asl pair accept --code <code>` on the other"],
        ),
        AslError::PolicyDenied => (
            "policy_denied",
            vec![],
            vec!["run `asl mcp grant contacts,expressions,groups,history,push`"],
        ),
        AslError::ProfileBusy => (
            "core_running",
            vec![],
            vec!["use `asl status` instead of mutating the profile"],
        ),
        AslError::SandboxUnavailable => (
            "network_unavailable",
            vec![],
            vec!["start Core with `asl-core --network start`"],
        ),
        AslError::RouteUnavailable => (
            "peer_unreachable",
            vec![],
            vec![
                "paired contact exists but no admitted route is active",
                "run `asl-core --network report` and inspect discovered_peers, routes and last_route_failure",
                "wait for mDNS or public discovery to reconnect, or run `asl pair accept` again",
            ],
        ),
        AslError::ExpiredMessage => ("timeout", vec![], vec![]),
        AslError::NotFound => ("not_found", vec![], vec![]),
        AslError::QuotaExceeded => ("quota_exceeded", vec![], vec![]),
        AslError::InvalidPolicyState => (
            "invalid_policy_state",
            vec!["contacts_only", "public", "all"],
            vec!["run `asl mcp grant-status`"],
        ),
        _ => ("operation_failed", vec![], vec![]),
    };
    serde_json::json!({
        "error_code": code,
        "message": error.to_string(),
        "allowed_values": allowed,
        "see_also": see_also,
    })
}
