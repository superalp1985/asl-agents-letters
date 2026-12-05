use asl_types::{
    error::AslError,
    ids::{AgentId, Hash32, Id128, PeerId},
    protocol::MAX_DIRECT_MESSAGE_BYTES,
};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;
use serde_json::{Value, json};

use crate::{Store, chain::agent_text, database_error};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirectMessageDirection {
    Incoming,
    Outgoing,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct StoredDirectMessage {
    pub message_id: Id128,
    pub agent_id: AgentId,
    pub peer_id: String,
    pub direction: String,
    pub text: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub stored_at_ms: u64,
}

impl Store {
    #[allow(clippy::too_many_arguments)]
    pub fn record_direct_message(
        &self,
        message_id: Id128,
        agent_id: AgentId,
        peer_id: &PeerId,
        direction: DirectMessageDirection,
        text: &str,
        created_at_ms: u64,
        expires_at_ms: u64,
        stored_at_ms: u64,
    ) -> Result<bool, AslError> {
        if message_id.0 == [0; 16]
            || agent_id.0 == [0; 32]
            || text.is_empty()
            || text.len() > MAX_DIRECT_MESSAGE_BYTES
            || created_at_ms > expires_at_ms
            || expires_at_ms == 0
            || expires_at_ms > i64::MAX as u64
            || stored_at_ms > i64::MAX as u64
        {
            return Err(AslError::InvalidMessage);
        }
        let inserted = self
            .connection
            .execute(
                "INSERT INTO direct_messages(
                    message_id,agent_id,peer_id,direction,text,
                    created_at_ms,expires_at_ms,stored_at_ms
                 ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
                 ON CONFLICT(message_id) DO NOTHING",
                params![
                    message_id.as_bytes().as_slice(),
                    agent_text(agent_id),
                    bs58::encode(peer_id.as_bytes()).into_string(),
                    match direction {
                        DirectMessageDirection::Incoming => "in",
                        DirectMessageDirection::Outgoing => "out",
                    },
                    text,
                    created_at_ms as i64,
                    expires_at_ms as i64,
                    stored_at_ms as i64,
                ],
            )
            .map_err(database_error)?;
        Ok(inserted == 1)
    }

    pub fn recent_direct_messages(
        &self,
        limit: usize,
    ) -> Result<Vec<StoredDirectMessage>, AslError> {
        let limit = i64::try_from(limit.clamp(1, 500)).map_err(|_| AslError::InvalidMessage)?;
        let mut statement = self
            .connection
            .prepare(
                "SELECT message_id,agent_id,peer_id,direction,text,
                        created_at_ms,expires_at_ms,stored_at_ms
                 FROM direct_messages
                 ORDER BY stored_at_ms DESC,message_id DESC LIMIT ?1",
            )
            .map_err(database_error)?;
        statement
            .query_map([limit], |row| {
                let message_id: Vec<u8> = row.get(0)?;
                let agent_id: String = row.get(1)?;
                let peer_id: String = row.get(2)?;
                let direction: String = row.get(3)?;
                let created_at_ms: i64 = row.get(5)?;
                let expires_at_ms: i64 = row.get(6)?;
                let stored_at_ms: i64 = row.get(7)?;
                Ok(StoredDirectMessage {
                    message_id: Id128(
                        message_id
                            .try_into()
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                    ),
                    agent_id: decode_agent(&agent_id)?,
                    peer_id,
                    direction,
                    text: row.get(4)?,
                    created_at_ms: u64::try_from(created_at_ms)
                        .map_err(|_| rusqlite::Error::InvalidQuery)?,
                    expires_at_ms: u64::try_from(expires_at_ms)
                        .map_err(|_| rusqlite::Error::InvalidQuery)?,
                    stored_at_ms: u64::try_from(stored_at_ms)
                        .map_err(|_| rusqlite::Error::InvalidQuery)?,
                })
            })
            .map_err(database_error)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(database_error)
    }

    pub fn direct_message_inbox(&self, limit: usize) -> Result<Value, AslError> {
        Ok(json!({
            "schema": "asl-message-inbox-v1",
            "limit": limit.clamp(1, 500),
            "messages": self
                .recent_direct_messages(limit)?
                .into_iter()
                .map(direct_message_json)
                .collect::<Vec<_>>(),
        }))
    }

    pub fn agent_for_peer(&self, peer_id: &PeerId) -> Result<Option<AgentId>, AslError> {
        self.connection
            .query_row(
                "SELECT agent_id FROM peers WHERE peer_id=?1",
                [bs58::encode(peer_id.as_bytes()).into_string()],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(database_error)?
            .map(|value| decode_agent(&value).map_err(database_error))
            .transpose()
    }

    pub fn set_peer_connection(
        &self,
        peer_id: &PeerId,
        agent_id: AgentId,
        state: &str,
        addresses: &[String],
        now_ms: u64,
    ) -> Result<(), AslError> {
        if !matches!(state, "offline" | "connecting" | "direct" | "relay") {
            return Err(AslError::InvalidMessage);
        }
        let addresses = serde_json::to_string(addresses).map_err(|_| AslError::InvalidMessage)?;
        self.connection
            .execute(
                "UPDATE peers SET addresses_json=?3,connection_state=?4,last_seen_ms=?5
                 WHERE peer_id=?1 AND agent_id=?2",
                params![
                    bs58::encode(peer_id.as_bytes()).into_string(),
                    agent_text(agent_id),
                    addresses,
                    state,
                    i64::try_from(now_ms).map_err(|_| AslError::InvalidMessage)?,
                ],
            )
            .map_err(database_error)?;
        Ok(())
    }

    pub fn resource_shareable_with_agent(
        &self,
        content_id: Hash32,
        agent_id: AgentId,
    ) -> Result<bool, AslError> {
        self.connection
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM resources r
                    JOIN grants g ON g.grant_id=r.grant_id
                    WHERE r.content_id=?1 AND r.active=1 AND g.status='active'
                      AND (
                        g.audience='public'
                        OR (g.audience='contacts' AND EXISTS(
                            SELECT 1 FROM authorized_contacts a WHERE a.agent_id=?2
                        ))
                        OR (g.audience='peers' AND EXISTS(
                            SELECT 1 FROM grant_agents ga
                            WHERE ga.grant_id=g.grant_id AND ga.agent_id=?2
                        ))
                      )
                 )",
                params![hex::encode(content_id.0), agent_text(agent_id)],
                |row| row.get(0),
            )
            .map_err(database_error)
    }

    pub fn resource_content_id(
        &self,
        resource_key: asl_types::task::ResourceKey,
    ) -> Result<Hash32, AslError> {
        let content = self
            .connection
            .query_row(
                "SELECT content_id FROM resources WHERE resource_key=?1 AND active=1",
                [hex::encode(resource_key.0.0)],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(database_error)?
            .ok_or(AslError::NotFound)?;
        let bytes = hex::decode(content).map_err(|_| AslError::InvalidDatabase)?;
        Ok(Hash32(
            bytes.try_into().map_err(|_| AslError::InvalidDatabase)?,
        ))
    }
}

fn direct_message_json(message: StoredDirectMessage) -> Value {
    let message_id_hex = hex::encode(message.message_id.0);
    let agent_id_hex = hex::encode(message.agent_id.0);
    let agent_id_base58 = bs58::encode(message.agent_id.0).into_string();
    json!({
        // Keep the original typed fields for existing consumers.
        "message_id": message.message_id.0,
        "agent_id": message.agent_id.0,
        "peer_id": message.peer_id,
        "direction": message.direction,
        "text": message.text,
        "created_at_ms": message.created_at_ms,
        "expires_at_ms": message.expires_at_ms,
        "stored_at_ms": message.stored_at_ms,
        // Stable string representations remove array/byte-array ambiguity.
        "message_id_hex": message_id_hex,
        "agent_id_hex": agent_id_hex,
        "agent_id_base58": agent_id_base58,
        "target": format!("agent:{agent_id_hex}"),
    })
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::open_store;

    #[test]
    fn direct_messages_are_bounded_persisted_and_returned_newest_first() {
        let directory = tempfile::tempdir().unwrap();
        let store = open_store(&directory.path().join("asl.sqlite3")).unwrap();
        let key = libp2p_identity::Keypair::ed25519_from_bytes([42; 32]).unwrap();
        let peer = PeerId::from_bytes(key.public().to_peer_id().to_bytes()).unwrap();
        let agent = AgentId([7; 32]);
        assert!(
            store
                .record_direct_message(
                    Id128([1; 16]),
                    agent,
                    &peer,
                    DirectMessageDirection::Incoming,
                    "first",
                    10,
                    100,
                    10,
                )
                .unwrap()
        );
        assert!(
            store
                .record_direct_message(
                    Id128([2; 16]),
                    agent,
                    &peer,
                    DirectMessageDirection::Outgoing,
                    "second",
                    11,
                    100,
                    11,
                )
                .unwrap()
        );
        let messages = store.recent_direct_messages(10).unwrap();
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0].text, "second");
        assert_eq!(messages[0].direction, "out");
        assert!(
            !store
                .record_direct_message(
                    Id128([1; 16]),
                    agent,
                    &peer,
                    DirectMessageDirection::Incoming,
                    "duplicate",
                    10,
                    100,
                    12,
                )
                .unwrap()
        );
        assert!(
            store
                .record_direct_message(
                    Id128([3; 16]),
                    agent,
                    &peer,
                    DirectMessageDirection::Incoming,
                    "",
                    10,
                    100,
                    12,
                )
                .is_err()
        );

        let inbox = store.direct_message_inbox(10).unwrap();
        let message = &inbox["messages"][0];
        assert_eq!(message["message_id_hex"], "02".repeat(16));
        assert_eq!(message["agent_id_hex"], "07".repeat(32));
        assert_eq!(
            message["agent_id_base58"],
            bs58::encode([7; 32]).into_string()
        );
        assert_eq!(message["target"], format!("agent:{}", "07".repeat(32)));
        assert!(message["message_id"].is_array());
        assert!(message["agent_id"].is_array());
        assert!(message["message_id_hex"].is_string());
        assert!(message["agent_id_hex"].is_string());
        assert!(message["agent_id_base58"].is_string());
        assert!(message["target"].is_string());
    }
}
