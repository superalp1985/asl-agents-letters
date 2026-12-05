#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() {
    asl_app::logging::startup("worker", serde_json::json!({"role": "worker"}));
    if let Err(error) = asl_app::ipc::run_worker_child() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
