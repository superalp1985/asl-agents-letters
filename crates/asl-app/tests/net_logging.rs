use std::{
    fs,
    process::{Command, Stdio},
};

#[test]
fn net_component_writes_its_startup_record_under_asl_home() {
    let home = std::env::temp_dir().join(format!(
        "asl-net-log-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&home).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_asl-net"))
        .env("ASL_HOME", &home)
        .env("ASL_LOG_FORMAT", "json")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "asl-net must reject a missing startup prelude"
    );

    let log = fs::read_to_string(home.join("logs/net.log")).unwrap();
    assert!(log.contains("\"component\":\"net\""));
    assert!(log.contains("\"event\":\"startup\""));

    fs::remove_dir_all(home).unwrap();
}
