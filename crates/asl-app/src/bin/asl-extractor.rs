#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() {
    asl_app::logging::startup("extractor", serde_json::json!({"role": "extractor"}));
    if let Err(error) = asl_app::ipc::run_worker_child() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
