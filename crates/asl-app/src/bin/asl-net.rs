#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if matches!(args.as_slice(), [flag] if flag == "--help" || flag == "-h") {
        println!(
            "ASL Net {}\n\nThis is the sandboxed peer-network child.\nRun it through asl-core; for diagnostics use:\n  asl-core --network report\n  asl-core --data-directory <dir> --asl-role=net\n",
            env!("CARGO_PKG_VERSION")
        );
        return;
    }
    if matches!(args.as_slice(), [flag] if flag == "--version" || flag == "-V") {
        let build = asl_app::operator::version_report();
        println!(
            "ASL Net {} git={} source_dirty={}",
            build["version"].as_str().unwrap_or(env!("CARGO_PKG_VERSION")),
            build["git_commit"],
            build["source_dirty"]
        );
        return;
    }
    asl_app::logging::startup("net", serde_json::json!({"role": "net"}));
    if let Err(error) = asl_app::ipc::run_net_child() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
