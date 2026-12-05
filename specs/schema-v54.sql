CREATE TABLE IF NOT EXISTS direct_messages (
    message_id BLOB PRIMARY KEY CHECK(length(message_id) = 16),
    agent_id TEXT NOT NULL,
    peer_id TEXT,
    direction TEXT NOT NULL CHECK(direction IN ('in', 'out')),
    text TEXT NOT NULL CHECK(length(CAST(text AS BLOB)) BETWEEN 1 AND 16384),
    created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
    expires_at_ms INTEGER NOT NULL CHECK(expires_at_ms > created_at_ms),
    stored_at_ms INTEGER NOT NULL CHECK(stored_at_ms >= 0)
) STRICT;

CREATE INDEX IF NOT EXISTS direct_messages_recent
    ON direct_messages(stored_at_ms DESC, message_id);
