use std::{
    ffi::OsString,
    io::{self, IsTerminal},
    path::Path,
    time::Duration,
};

use age::secrecy::SecretString;
use asl_app::{
    identity::{AgentIdentity, DeviceIdentity},
    identity_onboarding::{self, IdentityOnboardingConfigV1, OnboardingPhaseV1},
    identity_registration::{
        IdentityRegistrationRequest, default_deadline, prepare_device_directory,
    },
    migration::{self, Selection},
    network_identity::NetworkIdentityConfigurationV1,
    paths::AppPaths,
    supervisor::Supervisor,
};
use asl_types::error::AslError;
use serde_json::json;
use zeroize::Zeroizing;

pub(super) fn run(args: &[OsString]) -> Result<(), AslError> {
    match args {
        [command, expected_agent_id] if command == "import-legacy-root" => {
            let expected_agent_id = expected_agent_id
                .to_str()
                .ok_or(AslError::InvalidIdentity)?;
            asl_app::profile_setup::migrate_legacy_core_profile(expected_agent_id, false)
        }
        [command, expected_agent_id, format]
            if command == "import-legacy-root" && format == "--json" =>
        {
            let expected_agent_id = expected_agent_id
                .to_str()
                .ok_or(AslError::InvalidIdentity)?;
            asl_app::profile_setup::migrate_legacy_core_profile(expected_agent_id, true)
        }
        [command, destination, options @ ..] if command == "export" => {
            let mut selection = Selection::default();
            for option in options {
                match option.to_str() {
                    Some("contacts") => selection.contacts = true,
                    Some("trust") => selection.trust = true,
                    Some("history") => selection.history = true,
                    Some("groups") => selection.groups = true,
                    _ => return Err(AslError::InvalidMessage),
                }
            }
            let root = std::env::var_os("ASL_HOME").ok_or(AslError::InvalidStorageRoot)?;
            let paths = AppPaths::open_existing(Path::new(&root))?;
            migration::export(
                &paths,
                Path::new(destination),
                prompt_passphrase(true)?,
                selection,
            )
        }
        [command, bundle, destination] if command == "import-new" => {
            let result = migration::import_new(
                Path::new(bundle),
                Path::new(destination),
                prompt_passphrase(false)?,
            )?;
            println!(
                "{}",
                serde_json::json!({
                    "agent_id": bs58::encode(result.agent_id.as_bytes()).into_string(),
                    "peer_id": bs58::encode(result.peer_id.as_bytes()).into_string(),
                    "state": "pending_device_registration",
                    "migration": result.migration,
                    "next_steps": [
                        "run asl-core --migration complete <destination> --authorize-old-device-revoke <exact source PeerId>; omit the authorization option when no source device is recorded"
                    ]
                })
            );
            Ok(())
        }
        [command, destination] if command == "complete" => {
            complete_migration(Path::new(destination), None)
        }
        [command, destination, authorization_flag, peer_id]
            if command == "complete" && authorization_flag == "--authorize-old-device-revoke" =>
        {
            let peer_id = peer_id.to_str().ok_or(AslError::InvalidMessage)?;
            complete_migration(Path::new(destination), Some(peer_id))
        }
        [command, destination, peer_id] if command == "authorize-old-device-revoke" => {
            let peer_id = peer_id.to_str().ok_or(AslError::InvalidMessage)?;
            let paths = AppPaths::open_existing(Path::new(destination))?;
            let status = migration::authorize_old_device_revocation(&paths, peer_id)?;
            println!(
                "{}",
                serde_json::to_string(&status).map_err(|_| AslError::InvalidMessage)?
            );
            Ok(())
        }
        [command, destination] if command == "status" => {
            let paths = AppPaths::open_existing(Path::new(destination))?;
            let status = migration::status(&paths)?;
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "schema": "asl-identity-migration-status-v1",
                    "migration": status
                }))
                .map_err(|_| AslError::InvalidMessage)?
            );
            Ok(())
        }
        [command] if command == "status" => {
            let root = std::env::var_os("ASL_HOME").ok_or(AslError::InvalidStorageRoot)?;
            let paths = AppPaths::open_existing(Path::new(&root))?;
            let status = migration::status(&paths)?;
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "schema": "asl-identity-migration-status-v1",
                    "migration": status
                }))
                .map_err(|_| AslError::InvalidMessage)?
            );
            Ok(())
        }
        [command, destination, sequence] if command == "registration-request" => {
            let sequence = sequence
                .to_str()
                .and_then(|value| value.parse::<u64>().ok())
                .filter(|value| *value > 1)
                .ok_or(AslError::InvalidMessage)?;
            prepare_registration_request(Path::new(destination), sequence)
        }
        [command, destination, sequence, deadline] if command == "revoke-request" => {
            let sequence = sequence
                .to_str()
                .and_then(|value| value.parse::<u64>().ok())
                .filter(|value| *value > 1)
                .ok_or(AslError::InvalidMessage)?;
            let deadline = deadline
                .to_str()
                .and_then(|value| value.parse::<u64>().ok())
                .filter(|value| *value > 0)
                .ok_or(AslError::InvalidMessage)?;
            prepare_revoke_request(Path::new(destination), sequence, deadline)
        }
        _ => Err(AslError::InvalidMessage),
    }
}

fn complete_migration(
    destination: &Path,
    authorized_old_peer_id: Option<&str>,
) -> Result<(), AslError> {
    let paths = AppPaths::open_existing(destination)?;
    completion_authorization(&paths, authorized_old_peer_id)?;
    let mut onboarding = match identity_onboarding::onboard(&paths) {
        Ok(status) => status,
        Err(error) => {
            println!(
                "{}",
                serde_json::to_string(&json!({
                    "schema": "asl-identity-migration-completion-v1",
                    "state": "onboarding_incomplete",
                    "migration": migration::status(&paths)?,
                    "onboarding": identity_onboarding::status(&paths)?,
                    "group_reentry": "group_owner_approval_required"
                }))
                .map_err(|_| AslError::InvalidMessage)?
            );
            return Err(error);
        }
    };
    if onboarding.phase == OnboardingPhaseV1::DirectoryInstalled {
        let config = IdentityOnboardingConfigV1::load(&paths.identity_onboarding_configuration())?;
        let identity = AgentIdentity::load_protected(&paths.agent_root_key())?;
        let commitment = onboarding
            .state_commitment
            .strip_prefix("0x")
            .unwrap_or(&onboarding.state_commitment);
        let commitment: [u8; 32] = alloy_primitives::hex::decode(commitment)
            .map_err(|_| AslError::InvalidIdentity)?
            .try_into()
            .map_err(|_| AslError::InvalidIdentity)?;
        match Supervisor::publish_signed_directory_once(
            &paths,
            identity.agent_id(),
            onboarding.registry_sequence,
            commitment,
            Duration::from_secs(config.publication_timeout_seconds),
        ) {
            Ok(()) => {
                onboarding = identity_onboarding::mark_directory_published(
                    &paths,
                    &onboarding.state_commitment,
                )?;
            }
            Err(_) => {
                onboarding = identity_onboarding::note_publication_failure(
                    &paths,
                    &onboarding.state_commitment,
                    "directory publication is pending; rerun migration completion",
                )?;
            }
        }
    }
    let migration = migration::status(&paths)?.ok_or(AslError::NotFound)?;
    println!(
        "{}",
        serde_json::to_string(&json!({
            "schema": "asl-identity-migration-completion-v1",
            "migration": migration,
            "onboarding": onboarding,
            "group_reentry": "group_owner_approval_required"
        }))
        .map_err(|_| AslError::InvalidMessage)?
    );
    Ok(())
}

fn completion_authorization(
    paths: &AppPaths,
    authorized_old_peer_id: Option<&str>,
) -> Result<migration::IdentityMigrationStatusV1, AslError> {
    let status = migration::status(paths)?.ok_or(AslError::NotFound)?;
    match (status.source_device.as_ref(), authorized_old_peer_id) {
        (Some(source), Some(peer_id)) if source.peer_id == peer_id => {
            if status.old_device_revocation_authorized {
                Ok(status)
            } else {
                migration::authorize_old_device_revocation(paths, peer_id)
            }
        }
        (Some(_), _) | (None, Some(_)) => Err(AslError::PolicyDenied),
        (None, None) => Ok(status),
    }
}

fn prepare_registration_request(destination: &Path, sequence: u64) -> Result<(), AslError> {
    let paths = AppPaths::open_existing(destination)?;
    let identity = AgentIdentity::load_protected(&paths.agent_root_key())?;
    let device = DeviceIdentity::load_protected(&paths.device_key())?;
    let (bytes, commitment) =
        prepare_device_directory(&identity, &device, sequence, unix_time_ms()?)?;
    if std::fs::symlink_metadata(paths.signed_device_directory()).is_err() {
        std::fs::write(paths.signed_device_directory(), bytes)?;
    }
    let configuration =
        NetworkIdentityConfigurationV1::load(&paths.network_identity_configuration())?
            .ok_or(AslError::InvalidIdentity)?;
    let request = IdentityRegistrationRequest::build_update(
        &identity,
        configuration.resolver.deployment,
        commitment,
        sequence,
        default_deadline()?,
    )?;
    println!(
        "{}",
        serde_json::to_string(&request).map_err(|_| AslError::InvalidMessage)?
    );
    Ok(())
}

fn prepare_revoke_request(
    destination: &Path,
    sequence: u64,
    deadline: u64,
) -> Result<(), AslError> {
    let paths = AppPaths::open_existing(destination)?;
    let identity = AgentIdentity::load_protected(&paths.agent_root_key())?;
    let configuration =
        NetworkIdentityConfigurationV1::load(&paths.network_identity_configuration())?
            .ok_or(AslError::InvalidIdentity)?;
    let request = IdentityRegistrationRequest::build_revoke(
        &identity,
        configuration.resolver.deployment,
        sequence,
        deadline,
    )?;
    println!(
        "{}",
        serde_json::to_string(&request).map_err(|_| AslError::InvalidMessage)?
    );
    Ok(())
}

fn unix_time_ms() -> Result<u64, AslError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| AslError::ExpiredMessage)?
        .as_millis()
        .try_into()
        .map_err(|_| AslError::InvalidMessage)
}

fn prompt_passphrase(confirm: bool) -> Result<SecretString, AslError> {
    if !io::stdin().is_terminal() {
        return Err(AslError::PolicyDenied);
    }
    let passphrase = Zeroizing::new(rpassword::prompt_password("Migration passphrase: ")?);
    if passphrase.is_empty() || passphrase.len() > 1024 {
        return Err(AslError::InvalidMessage);
    }
    if confirm {
        let repeated = Zeroizing::new(rpassword::prompt_password("Repeat passphrase: ")?);
        if *repeated != *passphrase {
            return Err(AslError::InvalidMessage);
        }
    }
    Ok(passphrase.as_str().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use asl_app::{
        identity_registration::prepare_device_directory,
        migration::{self, IdentityMigrationPhaseV1},
    };
    use asl_store::open_store;

    fn imported_profile(with_source_device: bool) -> (tempfile::TempDir, AppPaths, Option<String>) {
        let fixture = tempfile::tempdir().unwrap();
        let source = AppPaths::open(&fixture.path().join("source")).unwrap();
        let identity = AgentIdentity::generate().unwrap();
        identity
            .save_protected_new(&source.agent_root_key())
            .unwrap();
        let device = DeviceIdentity::generate().unwrap();
        device.save_protected_new(&source.device_key()).unwrap();
        drop(open_store(&source.state().join("asl.sqlite3")).unwrap());

        if with_source_device {
            let (directory, _) =
                prepare_device_directory(&identity, &device, 1, unix_time_ms().unwrap()).unwrap();
            std::fs::write(source.signed_device_directory(), directory).unwrap();
        }

        let export_dir = fixture.path().join("export");
        std::fs::create_dir(&export_dir).unwrap();
        let bundle = export_dir.join("identity.age");
        migration::export(
            &source,
            &bundle,
            "migration passphrase".into(),
            Selection::default(),
        )
        .unwrap();
        let destination = fixture.path().join("destination");
        migration::import_new(&bundle, &destination, "migration passphrase".into()).unwrap();
        let paths = AppPaths::open_existing(&destination).unwrap();
        let old_peer_id = migration::status(&paths)
            .unwrap()
            .and_then(|status| status.source_device.map(|source| source.peer_id));
        (fixture, paths, old_peer_id)
    }

    #[test]
    fn completion_requires_the_exact_old_device_authorization_and_can_resume_it() {
        let (fixture, paths, old_peer_id) = imported_profile(true);
        let old_peer_id = old_peer_id.unwrap();
        let destination = fixture.path().join("destination");
        let other_peer_id =
            bs58::encode(DeviceIdentity::generate().unwrap().peer_id().as_bytes()).into_string();

        assert!(completion_authorization(&paths, None).is_err());
        assert!(matches!(
            run(&[
                OsString::from("complete"),
                destination.as_os_str().to_os_string()
            ]),
            Err(AslError::PolicyDenied)
        ));
        assert!(completion_authorization(&paths, Some(&other_peer_id)).is_err());
        let pending = migration::status(&paths).unwrap().unwrap();
        assert_eq!(
            pending.phase,
            IdentityMigrationPhaseV1::AwaitingOldDeviceRevocationAuthorization
        );
        assert!(!pending.old_device_revocation_authorized);

        let authorized = completion_authorization(&paths, Some(&old_peer_id)).unwrap();
        assert!(authorized.old_device_revocation_authorized);
        assert_eq!(
            authorized.phase,
            IdentityMigrationPhaseV1::ReadyForOnboarding
        );
        let signature = authorized.old_device_revocation_signature.clone();
        let resumed = completion_authorization(&paths, Some(&old_peer_id)).unwrap();
        assert_eq!(resumed.old_device_revocation_signature, signature);
    }

    #[test]
    fn completion_without_a_source_device_rejects_unneeded_revocation_authorization() {
        let (_fixture, paths, old_peer_id) = imported_profile(false);
        assert!(old_peer_id.is_none());

        let status = completion_authorization(&paths, None).unwrap();
        assert!(!status.old_device_revocation_authorized);
        assert!(
            completion_authorization(
                &paths,
                Some(
                    &bs58::encode(DeviceIdentity::generate().unwrap().peer_id().as_bytes())
                        .into_string()
                )
            )
            .is_err()
        );
    }
}
