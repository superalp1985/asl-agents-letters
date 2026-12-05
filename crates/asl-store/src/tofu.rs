use asl_types::{
    error::AslError,
    ids::AgentId,
    protocol::DeviceCertificate,
    record::{DeviceDirectory, device_directory_commitment},
};
use rusqlite::{OptionalExtension, TransactionBehavior, params};

use crate::{Store, chain::agent_text, database_error};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TofuIdentityBinding {
    pub agent_id: AgentId,
    pub controller_address: [u8; 20],
    pub state_commitment: [u8; 32],
    pub sequence: u64,
    pub first_seen_ms: u64,
    pub updated_at_ms: u64,
}

impl Store {
    pub fn tofu_identity_state(&self, agent_id: AgentId) -> Result<String, AslError> {
        self.connection
            .query_row(
                "SELECT identity_state FROM agents WHERE agent_id=?1",
                [agent_text(agent_id)],
                |row| row.get(0),
            )
            .map_err(database_error)
    }

    pub fn tofu_identity_bindings(&self) -> Result<Vec<TofuIdentityBinding>, AslError> {
        let mut statement = self
            .connection
            .prepare(
                "SELECT agent_id,controller_address,state_commitment,sequence,
                        first_seen_ms,updated_at_ms
                 FROM tofu_identity_bindings ORDER BY agent_id",
            )
            .map_err(database_error)?;
        let rows = statement
            .query_map([], |row| {
                let agent: String = row.get(0)?;
                let first_seen_ms: i64 = row.get(4)?;
                let updated_at_ms: i64 = row.get(5)?;
                Ok(TofuIdentityBinding {
                    agent_id: decode_agent(&agent)?,
                    controller_address: row.get(1)?,
                    state_commitment: row.get(2)?,
                    sequence: u64::try_from(row.get::<_, i64>(3)?)
                        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(3, 0))?,
                    first_seen_ms: u64::try_from(first_seen_ms)
                        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(4, 0))?,
                    updated_at_ms: u64::try_from(updated_at_ms)
                        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(5, 0))?,
                })
            })
            .map_err(database_error)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(database_error)
    }

    pub fn record_tofu_directory(
        &mut self,
        directory: &DeviceDirectory,
        controller_address: [u8; 20],
        devices: &[(DeviceCertificate, [u8; 32])],
        now_ms: u64,
    ) -> Result<(), AslError> {
        if directory.agent_id == AgentId([0; 32])
            || now_ms > i64::MAX as u64
            || devices.len() != directory.devices.len()
        {
            return Err(AslError::InvalidIdentity);
        }
        let commitment = device_directory_commitment(directory)?.0;
        let agent = agent_text(directory.agent_id);
        let now = now_ms as i64;
        let sequence = i64::try_from(directory.registry_sequence)
            .map_err(|_| AslError::InvalidIdentity)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(database_error)?;
        tx.execute(
            "INSERT INTO agents(agent_id,identity_state) VALUES (?1,'verified')
             ON CONFLICT(agent_id) DO NOTHING",
            [&agent],
        )
        .map_err(database_error)?;
        let existing: Option<([u8; 20], [u8; 32], i64, i64)> = tx
            .query_row(
                "SELECT controller_address,state_commitment,sequence,first_seen_ms
                 FROM tofu_identity_bindings WHERE agent_id=?1",
                [&agent],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(database_error)?;
        let first_seen_ms = match existing {
            None => now,
            Some((controller, previous_commitment, previous_sequence, first_seen_ms)) => {
                let identity_state: String = tx
                    .query_row(
                        "SELECT identity_state FROM agents WHERE agent_id=?1",
                        [&agent],
                        |row| row.get(0),
                    )
                    .map_err(database_error)?;
                if identity_state != "verified" {
                    return Err(AslError::PolicyVersionConflict);
                }
                if controller != controller_address
                    || sequence < previous_sequence
                    || (sequence == previous_sequence && previous_commitment != commitment)
                {
                    tx.execute(
                        "UPDATE agents SET identity_state='changed' WHERE agent_id=?1",
                        [&agent],
                    )
                    .map_err(database_error)?;
                    tx.commit().map_err(database_error)?;
                    return Err(AslError::PolicyVersionConflict);
                }
                first_seen_ms
            }
        };
        tx.execute(
            "INSERT INTO tofu_identity_bindings(
                agent_id,controller_address,state_commitment,sequence,
                first_seen_ms,updated_at_ms
             ) VALUES (?1,?2,?3,?4,?5,?6)
             ON CONFLICT(agent_id) DO UPDATE SET
                state_commitment=excluded.state_commitment,
                sequence=excluded.sequence,
                updated_at_ms=excluded.updated_at_ms",
            params![
                agent,
                controller_address,
                commitment,
                sequence,
                first_seen_ms,
                now
            ],
        )
        .map_err(database_error)?;
        for (certificate, device_key) in devices {
            if certificate.agent_id != directory.agent_id {
                return Err(AslError::InvalidDeviceCertificate);
            }
            let peer = bs58::encode(certificate.peer_id.as_bytes()).into_string();
            let expires = i64::try_from(certificate.expires_at_ms)
                .map_err(|_| AslError::InvalidDeviceCertificate)?;
            let serial = i64::try_from(certificate.serial)
                .map_err(|_| AslError::InvalidDeviceCertificate)?;
            tx.execute(
                "INSERT INTO device_identities(
                    peer_id,agent_id,public_key_hex,certificate_cbor,
                    certificate_serial,certificate_expires_ms,created_at_ms
                 ) VALUES (?1,?2,?3,?4,?5,?6,?7)
                 ON CONFLICT(peer_id) DO NOTHING",
                params![
                    peer,
                    agent,
                    hex::encode(device_key),
                    certificate.to_canonical_cbor()?,
                    serial,
                    expires,
                    now
                ],
            )
            .map_err(database_error)?;
            tx.execute(
                "INSERT INTO peers(peer_id,agent_id,last_seen_ms)
                 SELECT peer_id,agent_id,?3 FROM device_identities
                 WHERE peer_id=?1 AND agent_id=?2 AND certificate_cbor=?4
                   AND revoked_at_ms IS NULL
                 ON CONFLICT(peer_id) DO UPDATE SET
                    last_seen_ms=max(peers.last_seen_ms,excluded.last_seen_ms)
                 WHERE peers.agent_id=excluded.agent_id",
                params![
                    bs58::encode(certificate.peer_id.as_bytes()).into_string(),
                    agent,
                    now,
                    certificate.to_canonical_cbor()?
                ],
            )
            .map_err(database_error)?;
        }
        tx.execute(
            "UPDATE agents SET identity_state='verified' WHERE agent_id=?1",
            [&agent],
        )
        .map_err(database_error)?;
        tx.commit().map_err(database_error)?;
        if let Some(device) = directory.devices.first() {
            let _ = self.record_pairing_trust_marker(
                directory.agent_id,
                &device.peer_id,
                "tofu_first_seen",
                now_ms,
            );
        }
        Ok(())
    }
}

fn decode_agent(value: &str) -> Result<AgentId, rusqlite::Error> {
    let bytes = bs58::decode(value)
        .into_vec()
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    Ok(AgentId(
        bytes
            .try_into()
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
    ))
}
