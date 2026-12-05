use std::process::Command;

use asl_app::{network_settings::NetworkSettingsV1, paths::AppPaths};

#[test]
fn peer_disconnect_and_reconnect_only_change_local_network_settings() {
    let root = std::env::temp_dir().join(format!(
        "asl-network-peer-control-{}",
        libp2p_identity::PeerId::random()
    ));
    let paths = AppPaths::open(&root).unwrap();
    let peer = libp2p_identity::Keypair::generate_ed25519()
        .public()
        .to_peer_id()
        .to_string();
    let run = |action: &str| {
        Command::new(env!("CARGO_BIN_EXE_asl-core"))
            .args(["--network", "peer", action, &peer])
            .env("ASL_HOME", &root)
            .output()
            .unwrap()
    };

    let disconnected = run("disconnect");
    assert!(
        disconnected.status.success(),
        "{}",
        String::from_utf8_lossy(&disconnected.stderr)
    );
    let settings = NetworkSettingsV1::load(&paths.network_settings_configuration()).unwrap();
    assert_eq!(
        settings.disconnected_peers.as_slice(),
        std::slice::from_ref(&peer)
    );
    assert!(!paths.state().join("asl.sqlite3").exists());

    let reconnected = run("reconnect");
    assert!(
        reconnected.status.success(),
        "{}",
        String::from_utf8_lossy(&reconnected.stderr)
    );
    let settings = NetworkSettingsV1::load(&paths.network_settings_configuration()).unwrap();
    assert!(settings.disconnected_peers.is_empty());
    assert!(!paths.state().join("asl.sqlite3").exists());

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn network_configure_listen_prefix_updates_the_same_settings_file() {
    let root = std::env::temp_dir().join(format!(
        "asl-network-configure-{}",
        libp2p_identity::PeerId::random()
    ));
    let paths = AppPaths::open(&root).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_asl-core"))
        .args(["--network", "configure", "listen", "on", "4101", "4102"])
        .env("ASL_HOME", &root)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let settings = NetworkSettingsV1::load(&paths.network_settings_configuration()).unwrap();
    assert!(settings.listen_on_interfaces);
    assert_eq!(settings.tcp_port, 4101);
    assert_eq!(settings.quic_port, 4102);

    std::fs::remove_dir_all(root).unwrap();
}
