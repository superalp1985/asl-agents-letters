CREATE TABLE IF NOT EXISTS tofu_identity_bindings (
    agent_id TEXT PRIMARY KEY REFERENCES agents(agent_id),
    controller_address BLOB NOT NULL CHECK(length(controller_address) = 20),
    state_commitment BLOB NOT NULL CHECK(length(state_commitment) = 32),
    sequence INTEGER NOT NULL CHECK(sequence >= 0),
    first_seen_ms INTEGER NOT NULL CHECK(first_seen_ms >= 0),
    updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= first_seen_ms)
) STRICT;
