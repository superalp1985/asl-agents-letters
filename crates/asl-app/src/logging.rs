use std::{
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use serde_json::{Value, json};

pub fn build_info() -> Value {
    let mut directories = Vec::new();
    if let Ok(executable) = std::env::current_exe()
        && let Some(parent) = executable.parent()
    {
        directories.push(parent.to_path_buf());
        directories.extend(parent.ancestors().skip(1).take(4).map(Path::to_path_buf));
    }
    let path = std::env::var_os("ASL_BUILD_INFO")
        .map(PathBuf::from)
        .filter(|path| path.is_file())
        .or_else(|| {
            directories
                .into_iter()
                .map(|directory| directory.join("BUILD-INFO.json"))
                .find(|path| path.is_file())
        });
    let build = path
        .and_then(|path| std::fs::read(path).ok())
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .unwrap_or_else(|| json!({ "version": env!("CARGO_PKG_VERSION") }));
    json!({
        "version": build.get("version").and_then(Value::as_str).unwrap_or(env!("CARGO_PKG_VERSION")),
        "git_commit": build.get("git_commit").cloned().unwrap_or(Value::Null),
        "release_id": build.get("release_id").cloned().unwrap_or(Value::Null),
        "source_dirty": build.get("source_dirty").cloned().unwrap_or(Value::Null),
        "target": build.get("target").cloned().unwrap_or(Value::Null),
    })
}

pub fn event(component: &str, level: &str, event: &str, fields: Value) {
    if !enabled(level) {
        return;
    }
    let Some(home) = std::env::var_os("ASL_HOME").map(PathBuf::from) else {
        return;
    };
    if !home.is_absolute() {
        return;
    }
    let logs = home.join("logs");
    if std::fs::create_dir_all(&logs).is_err() {
        return;
    }
    let path = logs.join(format!("{component}.log"));
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let Ok(mut file) = options.open(path) else {
        return;
    };
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or_default();
    let line = if std::env::var("ASL_LOG_FORMAT").is_ok_and(|value| value == "json") {
        json!({
            "time_ms": now_ms,
            "component": component,
            "level": level,
            "event": event,
            "fields": fields,
        })
        .to_string()
    } else {
        format!("{now_ms} {level} {component} {event} {fields}")
    };
    let _ = writeln!(file, "{line}");
}

pub fn startup(component: &str, fields: Value) {
    event(
        component,
        "info",
        "startup",
        json!({
            "build": build_info(),
            "profile": std::env::var_os("ASL_HOME")
                .map(|path| PathBuf::from(path).to_string_lossy().into_owned()),
            "details": fields,
        }),
    );
}

fn enabled(level: &str) -> bool {
    let configured = std::env::var("ASL_LOG_LEVEL").unwrap_or_else(|_| "info".into());
    severity(level) <= severity(&configured)
}

fn severity(level: &str) -> u8 {
    match level {
        "error" => 0,
        "warn" => 1,
        "info" => 2,
        "debug" => 3,
        _ => 2,
    }
}
