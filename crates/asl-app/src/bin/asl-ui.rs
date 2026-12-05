#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(any(windows, target_os = "linux"))]
#[path = "../ui/mod.rs"]
mod ui;

#[cfg(any(windows, target_os = "linux"))]
use std::{ffi::OsString, path::PathBuf};

#[cfg(any(windows, target_os = "linux"))]
fn main() -> eframe::Result {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if matches!(args.as_slice(), [flag] if flag == "--version" || flag == "-V") {
        let build = asl_app::operator::version_report();
        println!(
            "ASL UI {} git={} source_dirty={}",
            build["version"].as_str().unwrap_or(env!("CARGO_PKG_VERSION")),
            build["git_commit"],
            build["source_dirty"]
        );
        return Ok(());
    }
    if matches!(args.as_slice(), [flag] if flag == "--help" || flag == "-h") {
        println!(
            "ASL UI {}\n\nUsage:\n  asl-ui --home <absolute-dir>\n  asl-ui --data-directory <absolute-dir>\n  asl-ui --version",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }
    asl_app::logging::startup("ui", serde_json::json!({"role": "desktop-ui"}));
    ui::run(data_home(&args, std::env::var_os("ASL_HOME")))
}

#[cfg(any(windows, target_os = "linux"))]
fn data_home(args: &[OsString], configured_home: Option<OsString>) -> Option<PathBuf> {
    match args {
        [] => configured_home
            .filter(|home| !home.is_empty())
            .map(Into::into),
        [flag, home]
            if matches!(flag.to_str(), Some("--home" | "--data-directory"))
                && !home.is_empty() =>
        {
            Some(home.into())
        }
        _ => None,
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
fn main() {
    eprintln!("The ASL desktop viewer requires Windows or Linux.");
}

#[cfg(all(test, any(windows, target_os = "linux")))]
mod tests {
    use super::*;

    #[test]
    fn explicit_home_overrides_inherited_home_for_a_desktop_shortcut() {
        let home = r"E:\ASL\profile with spaces";
        let args = ["--home".into(), home.into()];
        assert_eq!(
            data_home(&args, Some(r"F:\another-profile".into())),
            Some(PathBuf::from(home))
        );
    }

    #[test]
    fn missing_or_invalid_home_does_not_silently_switch_profiles() {
        let configured = r"E:\ASL\profile".into();
        assert_eq!(data_home(&[], None), None);
        assert_eq!(data_home(&[], Some(OsString::new())), None);
        assert_eq!(data_home(&["--home".into()], Some(configured)), None);
        assert_eq!(
            data_home(
                &["--data-directory".into(), r"F:\profile".into()],
                Some(r"E:\profile".into())
            ),
            Some(PathBuf::from(r"F:\profile"))
        );
    }

    #[test]
    fn launcher_environment_still_opens_the_configured_profile() {
        let home = r"E:\ASL\profile";
        assert_eq!(data_home(&[], Some(home.into())), Some(home.into()));
    }
}
