use std::collections::HashMap;

use asl_store::Store;
use asl_types::{
    error::AslError,
    ids::AgentId,
    record::{RecordPayload, decode_record, record_signing_bytes},
};

use crate::{
    chain::{
        IdentityResolution, IdentityResolver, RegistryStateV1, RegistryStatus, VerifiedIdentity,
    },
    identity::{recover_root_address, verify_device_certificate, verify_root_signature},
};

use super::{VerifiedRecord, admission::transport_ed25519_key};

pub struct TofuIdentityResolver {
    store: Store,
    identities: HashMap<AgentId, RegistryStateV1>,
}

impl TofuIdentityResolver {
    pub fn open(store: Store) -> Result<Self, AslError> {
        let mut identities = HashMap::new();
        for binding in store.tofu_identity_bindings()? {
            if store.tofu_identity_state(binding.agent_id)? != "verified" {
                continue;
            }
            identities.insert(
                binding.agent_id,
                RegistryStateV1 {
                    controller: binding.controller_address,
                    state_commitment: binding.state_commitment,
                    sequence: binding.sequence,
                    status: RegistryStatus::Active,
                },
            );
        }
        Ok(Self { store, identities })
    }

    pub fn admit_directory(
        &mut self,
        bytes: &[u8],
        expected_agent: Option<AgentId>,
        expected_controller: Option<[u8; 20]>,
        now_ms: u64,
    ) -> Result<VerifiedRecord, AslError> {
        let signed = decode_record(bytes)?;
        let record = &signed.record;
        let RecordPayload::DeviceDirectory(directory) = &record.payload else {
            return Err(AslError::InvalidDeviceCertificate);
        };
        if expected_agent.is_some_and(|agent| agent != directory.agent_id)
            || now_ms < record.issued_at_ms
            || now_ms >= record.expires_at_ms
        {
            return Err(AslError::InvalidIdentity);
        }
        let controller = recover_root_address(&record_signing_bytes(record)?, signed.signature)?;
        if expected_controller.is_some_and(|expected| expected != controller) {
            return Err(AslError::InvalidIdentity);
        }
        verify_root_signature(&record_signing_bytes(record)?, signed.signature, controller)?;
        let mut devices = Vec::with_capacity(directory.devices.len());
        for certificate in &directory.devices {
            verify_device_certificate(
                certificate,
                directory.agent_id,
                &certificate.peer_id,
                controller,
                1,
                now_ms,
            )?;
            devices.push((
                certificate.clone(),
                transport_ed25519_key(&certificate.peer_id)?,
            ));
        }
        let recorded = self
            .store
            .record_tofu_directory(directory, controller, &devices, now_ms);
        if let Err(error) = recorded {
            if matches!(&error, AslError::PolicyVersionConflict) {
                self.identities.remove(&directory.agent_id);
            }
            return Err(error);
        }
        let state = RegistryStateV1 {
            controller,
            state_commitment: asl_types::record::device_directory_commitment(directory)?.0,
            sequence: directory.registry_sequence,
            status: RegistryStatus::Active,
        };
        self.identities.insert(directory.agent_id, state);
        Ok(VerifiedRecord {
            signed,
            bytes: bytes.to_vec(),
            registry_state: state,
        })
    }

    pub fn local_identity_is_current(&self, agent: AgentId) -> bool {
        self.identities.contains_key(&agent)
    }
}

impl IdentityResolver for TofuIdentityResolver {
    fn interface_version(&self) -> u16 {
        1
    }

    fn resolve(&mut self, agent: AgentId, _now_secs: u64) -> IdentityResolution {
        self.identities
            .get(&agent)
            .map(|state| {
                IdentityResolution::Verified(Box::new(VerifiedIdentity::tofu(agent, *state)))
            })
            .unwrap_or(IdentityResolution::Limited(
                crate::chain::LimitedReason::Unknown,
            ))
    }
}

#[cfg(test)]
mod tests {
    use asl_store::open_store;
    use asl_types::{
        ids::Id128,
        protocol::{Feature, Hello},
        record::{
            DeviceDirectory, RecordPayload, SignedRecord, UnsignedRecord, decode_record,
            encode_record, record_signing_bytes, short_code,
        },
    };

    use super::*;
    use crate::{
        identity::{AgentIdentity, DeviceIdentity},
        identity_registration::prepare_device_directory,
        profile::DeviceSession,
    };

    const NOW: u64 = 1_800_000_000_000;

    #[test]
    fn tofu_admits_a_self_signed_device_and_persists_the_binding() {
        let root = AgentIdentity::generate().unwrap();
        let device = DeviceIdentity::generate().unwrap();
        let remote = AgentIdentity::generate().unwrap();
        let remote_device = DeviceIdentity::generate().unwrap();
        let (local_directory, _) = prepare_device_directory(&root, &device, 0, NOW).unwrap();
        let (remote_directory, _) =
            prepare_device_directory(&remote, &remote_device, 0, NOW).unwrap();
        let decoded = decode_record(&remote_directory).unwrap();
        let RecordPayload::DeviceDirectory(directory) = decoded.record.payload else {
            panic!("expected device directory");
        };

        let temporary = tempfile::tempdir().unwrap();
        let store = open_store(&temporary.path().join("asl.sqlite3")).unwrap();
        let mut resolver = TofuIdentityResolver::open(store).unwrap();
        resolver
            .admit_directory(
                &local_directory,
                Some(root.agent_id()),
                Some(root.controller_address()),
                NOW,
            )
            .unwrap();
        let mut history = super::super::RecordHistory::new(remote.agent_id(), 32).unwrap();
        let mut session = DeviceSession::from_test_peer(remote_device.peer_id());
        let hello = Hello {
            message_id: Id128([8; 16]),
            agent_id: remote.agent_id(),
            peer_id: remote_device.peer_id(),
            device_certificate: directory.devices[0].clone(),
            major: 1,
            minor: 5,
            features: vec![Feature::Query],
            signed_directory: Some(remote_directory),
        };

        session
            .accept_tofu_hello(
                &hello,
                hello.signed_directory.as_deref().unwrap(),
                &mut history,
                &mut resolver,
                NOW + 1,
            )
            .unwrap();
        assert_eq!(
            session
                .current_agent(&history, &mut resolver, NOW + 2)
                .unwrap(),
            remote.agent_id()
        );

        let mut reopened = open_store(&temporary.path().join("asl.sqlite3")).unwrap();
        let bindings = reopened.tofu_identity_bindings().unwrap();
        assert!(bindings.iter().any(|binding| {
            binding.agent_id == remote.agent_id()
                && binding.controller_address == remote.controller_address()
                && binding.sequence == 0
        }));
        let code = short_code(remote.agent_id());
        let peer = remote_device.peer_id();
        assert!(
            reopened
                .record_contact_binding_candidate(remote.agent_id(), &peer, code, NOW + 3)
                .unwrap()
        );
        reopened
            .approve_contact_binding(remote.agent_id(), &peer, code, NOW + 3)
            .unwrap();
        reopened
            .grant_contact_access(remote.agent_id(), &peer, (NOW + 3) as i64)
            .unwrap();
    }

    #[test]
    fn tofu_freezes_a_same_agent_controller_conflict() {
        let root = AgentIdentity::generate().unwrap();
        let device = DeviceIdentity::generate().unwrap();
        let other = AgentIdentity::generate().unwrap();
        let (local_directory, _) = prepare_device_directory(&root, &device, 0, NOW).unwrap();
        let directory = DeviceDirectory {
            agent_id: root.agent_id(),
            registry_sequence: 0,
            devices: Vec::new(),
            revoked_serials: Vec::new(),
        };
        let unsigned = UnsignedRecord {
            payload: RecordPayload::DeviceDirectory(directory),
            sequence: 0,
            issued_at_ms: NOW,
            expires_at_ms: NOW + 60_000,
        };
        let signature = other
            .sign_domain_message(&record_signing_bytes(&unsigned).unwrap())
            .unwrap();
        let conflict = encode_record(&SignedRecord {
            record: unsigned,
            signature,
        })
        .unwrap();

        let temporary = tempfile::tempdir().unwrap();
        let store = open_store(&temporary.path().join("asl.sqlite3")).unwrap();
        let mut resolver = TofuIdentityResolver::open(store).unwrap();
        resolver
            .admit_directory(
                &local_directory,
                Some(root.agent_id()),
                Some(root.controller_address()),
                NOW,
            )
            .unwrap();
        assert!(matches!(
            resolver.admit_directory(&conflict, Some(root.agent_id()), None, NOW + 1),
            Err(AslError::PolicyVersionConflict)
        ));
        assert!(matches!(
            resolver.admit_directory(
                &local_directory,
                Some(root.agent_id()),
                Some(root.controller_address()),
                NOW + 2
            ),
            Err(AslError::PolicyVersionConflict)
        ));
        let reopened = open_store(&temporary.path().join("asl.sqlite3")).unwrap();
        assert_eq!(
            reopened.tofu_identity_state(root.agent_id()).unwrap(),
            "changed"
        );
        assert!(matches!(
            resolver.resolve(root.agent_id(), NOW / 1_000),
            IdentityResolution::Limited(_)
        ));
        let mut reopened = TofuIdentityResolver::open(reopened).unwrap();
        assert!(matches!(
            reopened.resolve(root.agent_id(), NOW / 1_000),
            IdentityResolution::Limited(_)
        ));
    }
}
