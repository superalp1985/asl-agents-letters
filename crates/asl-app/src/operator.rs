use std::{
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

use asl_store::{
    contact_invites::{ContactInviteActionKind, ContactInviteActionPayload},
    dashboard::Dashboard,
    open_store,
};
use asl_policy::Audience;
use asl_types::{
    error::AslError,
    ids::{AgentId, Id128, PeerId},
    record::short_code,
};
use serde_json::{Value, json};

use crate::{
    contact_invite,
    identity::{AgentIdentity, DeviceIdentity},
    logging,
    paths::AppPaths,
};

const PAIR_WAIT: Duration = Duration::from_secs(25);

pub fn version_report() -> Value {
    logging::build_info()
}

pub fn identity_show(home: &Path) -> Result<Value, AslError> {
    let paths = open_paths(home)?;
    let identity = AgentIdentity::load_protected(&paths.agent_root_key())?;
    let device = DeviceIdentity::load_protected(&paths.device_key())?;
    let dashboard = Dashboard::load(&paths.existing_state_database()?)?;
    Ok(json!({
        "schema": "asl-identity-v1",
        "agent_id": bs58::encode(identity.agent_id().as_bytes()).into_string(),
        "peer_id": bs58::encode(device.peer_id().as_bytes()).into_string(),
        "binding_code": format!("{:016}", short_code(identity.agent_id())),
        "identity_state": dashboard.identity.identity_state,
        "chain_state": dashboard.identity.chain_state,
        "network_state": dashboard.identity.network_state,
        "binding_code_public": dashboard.binding_code_public,
        "admission_policy": if dashboard.contact_policy_revoked { "revoked" } else { "tofu" },
    }))
}

pub fn profile_status(home: &Path) -> Result<Value, AslError> {
    let paths = open_paths(home)?;
    let database = paths.existing_state_database()?;
    let dashboard = Dashboard::load(&database)?;
    let identity = identity_show(paths.root())?;
    let mut store = open_store(&database)?;
    let paired = store.paired_contacts()?;
    let bindings = store.contact_bindings()?;
    let pending_prompts = store.list_contact_invite_prompts(crate::supervisor::unix_time_ms()?)?;
    let actions = store.recent_contact_invite_actions(32)?;
    Ok(json!({
        "schema": "asl-status-v1",
        "profile": paths.root(),
        "build": logging::build_info(),
        "database_schema": store.schema_version(),
        "identity": identity,
        "network": dashboard.network_report,
        "network_pause_requested": dashboard.network_pause_requested,
        "peers": dashboard.nodes.into_iter().map(|node| json!({
            "peer_id": node.peer_id,
            "agent_id": node.agent_id,
            "identity_state": node.identity_state,
            "last_seen_ms": node.last_seen_ms,
            "connection_state": node.connection_state,
            "addresses": serde_json::from_str::<Value>(&node.addresses_json).unwrap_or_else(|_| json!([])),
        })).collect::<Vec<_>>(),
        "pairing": {
            "paired_contacts": paired.into_iter().map(|contact| json!({
                "agent_id": bs58::encode(contact.agent_id.as_bytes()).into_string(),
                "paired_at_ms": contact.paired_at_ms,
                "invite_id": alloy_primitives::hex::encode(contact.invite_id.0),
            })).collect::<Vec<_>>(),
            "bindings": bindings.into_iter().map(|binding| json!({
                "agent_id": bs58::encode(binding.agent_id.as_bytes()).into_string(),
                "peer_id": binding.peer_id,
                "state": match binding.state {
                    asl_store::contact_bindings::ContactBindingState::Bound => "bound",
                    asl_store::contact_bindings::ContactBindingState::Revoked => "revoked",
                },
                "updated_at_ms": binding.updated_at_ms,
            })).collect::<Vec<_>>(),
            "pending_prompts": pending_prompts.len(),
            "actions": actions.into_iter().map(|action| json!({
                "action_id": action.action_id,
                "kind": match action.kind {
                    ContactInviteActionKind::Add => "add",
                    ContactInviteActionKind::Import => "import",
                    ContactInviteActionKind::Decide => "decide",
                },
                "state": action.state,
                "result": action.result,
            })).collect::<Vec<_>>(),
        },
        "logs": paths.logs(),
    }))
}

pub fn doctor(home: &Path) -> Result<Value, AslError> {
    let status = profile_status(home)?;
    let paths = open_paths(home)?;
    let paired_contacts = status["pairing"]["paired_contacts"]
        .as_array()
        .map_or(0, Vec::len);
    let online_contacts = status["peers"]
        .as_array()
        .map_or(0, |peers| {
            peers
                .iter()
                .filter(|peer| {
                    matches!(
                        peer["connection_state"].as_str(),
                        Some("direct" | "relay")
                    )
                })
                .count()
        });
    let network_route_ready = (paired_contacts > 0
        && status["network"]["runtime"] == "running")
        .then_some(online_contacts > 0);
    let checks = json!({
        "profile_exists": paths.root().is_dir(),
        "database_exists": paths.existing_state_database().is_ok(),
        "agent_key_exists": paths.agent_root_key().is_file(),
        "device_key_exists": paths.device_key().is_file(),
        "logs_directory_exists": paths.logs().is_dir(),
        "network_running": status["network"]["runtime"] == "running",
        "paired_contacts": paired_contacts,
        "online_contacts": online_contacts,
        "network_route_ready": network_route_ready,
        "core_lock_present": paths.state().join("core-owner.lock").exists(),
    });
    let warnings = if network_route_ready == Some(false) {
        vec!["paired contacts exist but none has an admitted direct or relay route; inspect network report"]
    } else {
        Vec::new()
    };
    Ok(json!({
        "schema": "asl-doctor-v1",
        "ok": checks["database_exists"] == true
            && checks["agent_key_exists"] == true
            && checks["device_key_exists"] == true
            && network_route_ready != Some(false),
        "checks": checks,
        "warnings": warnings,
        "status": status,
    }))
}

pub fn pair_invite(
    home: &Path,
    note: &str,
    ttl_seconds: u64,
) -> Result<Value, AslError> {
    if !(60..=24 * 60 * 60).contains(&ttl_seconds) {
        return Err(AslError::InvalidMessage);
    }
    let paths = open_paths(home)?;
    ensure_app_grant(&paths)?;
    let identity = AgentIdentity::load_protected(&paths.agent_root_key())?;
    let device = DeviceIdentity::load_protected(&paths.device_key())?;
    let now = crate::supervisor::unix_time_ms()?;
    let token = contact_invite::token_from_short_code(&format!(
        "{:016}",
        short_code(identity.agent_id())
    ))?;
    let mut store = open_store(&paths.existing_state_database()?)?;
    let invite = if let Some(existing) = store.find_active_contact_invite_by_token(token, now)? {
        asl_types::contact_invite::ContactInviteV1 {
            version: asl_types::contact_invite::CONTACT_INVITE_VERSION,
            invite_id: existing.invite_id,
            token: existing.token,
            inviter: existing.agent_id,
            created_at_ms: existing.created_at_ms,
            expires_at_ms: existing.expires_at_ms,
            note: existing.note.unwrap_or_default(),
            provenance: existing.provenance,
            signature: asl_types::ids::Signature65(existing.signature),
        }
    } else {
        let invite = contact_invite::issue_for_binding_code(
            &identity,
            note,
            now,
            ttl_seconds.saturating_mul(1_000),
        )?;
        store.create_contact_invite_with_provenance(
            invite.invite_id,
            invite.token,
            invite.inviter,
            invite.created_at_ms,
            invite.expires_at_ms,
            &invite.note,
            invite.provenance,
            invite.signature.0,
        )?;
        invite
    };
    store.set_contact_invite_auto_accept(invite.invite_id, true, now)?;
    store.set_binding_code_public(true, now)?;
    Ok(json!({
        "schema": "asl-pair-invite-v1",
        "state": "ready",
        "invite_id": alloy_primitives::hex::encode(invite.invite_id.0),
        "binding_code": format!("{:016}", short_code(identity.agent_id())),
        "peer_id": bs58::encode(device.peer_id().as_bytes()).into_string(),
        "note": invite.note.clone(),
        "expires_at_ms": invite.expires_at_ms,
        "envelope": invite.to_envelope(now)?,
        "auto_accept": true,
        "next": "run `asl pair accept --code <binding_code>` on the other device",
    }))
}

pub fn pair_accept(home: &Path, code: &str, wait: bool) -> Result<Value, AslError> {
    let code = code.trim();
    let token = contact_invite::token_from_short_code(code)?;
    let parsed_code = code
        .parse::<u64>()
        .map_err(|_| AslError::InvalidMessage)?;
    let envelope = contact_invite::binding_code_envelope(parsed_code)?;
    let paths = open_paths(home)?;
    let mut store = open_store(&paths.existing_state_database()?)?;
    let action_id = store.enqueue_contact_invite_action(
        ContactInviteActionKind::Import,
        ContactInviteActionPayload::Envelope(envelope.into_bytes()),
        crate::supervisor::unix_time_ms()?,
    )?;
    let mut result = json!({
        "schema": "asl-pair-accept-v1",
        "state": "queued",
        "action_id": action_id,
        "code": code,
        "token": alloy_primitives::hex::encode(token.0),
    });
    if !wait {
        return Ok(result);
    }
    let deadline = std::time::Instant::now() + PAIR_WAIT;
    loop {
        let action = store
            .recent_contact_invite_actions(64)?
            .into_iter()
            .find(|action| action.action_id == action_id);
        let paired = store
            .paired_contacts()?
            .into_iter()
            .find(|contact| short_code(contact.agent_id) == parsed_code);
        if let Some(contact) = paired {
            result["state"] = json!("paired");
            result["contact"] = json!({
                "agent_id": bs58::encode(contact.agent_id.as_bytes()).into_string(),
                "paired_at_ms": contact.paired_at_ms,
                "invite_id": alloy_primitives::hex::encode(contact.invite_id.0),
            });
            return Ok(result);
        }
        if let Some(action) = action {
            result["action_state"] = json!(action.state);
            result["action_result"] = json!(action.result);
            if action.state == "failed" {
                result["state"] = json!("failed");
                return Ok(result);
            }
        }
        if std::time::Instant::now() >= deadline {
            result["state"] = json!("waiting");
            result["next"] = json!(
                "ensure Core is running with TOFU networking enabled, then run `asl pair status --json`"
            );
            return Ok(result);
        }
        thread::sleep(Duration::from_millis(250));
    }
}

pub fn pair_status(home: &Path) -> Result<Value, AslError> {
    profile_status(home)
}

pub fn send_message(home: &Path, target: &str, text: &str) -> Result<Value, AslError> {
    if text.is_empty() || text.len() > asl_types::protocol::MAX_DIRECT_MESSAGE_BYTES {
        return Err(AslError::InvalidMessage);
    }
    let paths = open_paths(home)?;
    ensure_app_grant(&paths)?;
    let agent = resolve_agent(&paths, target)?;
    crate::mcp::send_direct_message(
        paths.root().to_path_buf(),
        format!("agent:{}", alloy_primitives::hex::encode(agent.0)),
        text.to_owned(),
    )
}

pub fn message_inbox(home: &Path, limit: usize) -> Result<Value, AslError> {
    let paths = open_paths(home)?;
    open_store(&paths.existing_state_database()?)?.direct_message_inbox(limit)
}

pub fn file_send(home: &Path, target: &str, path: &Path) -> Result<Value, AslError> {
    if !path.is_absolute() || !path.is_file() {
        return Err(AslError::InvalidStorageRoot);
    }
    let paths = open_paths(home)?;
    ensure_app_grant(&paths)?;
    let agent = resolve_agent(&paths, target)?;
    let parent = path.parent().ok_or(AslError::InvalidStorageRoot)?;
    let filename = path
        .file_name()
        .ok_or(AslError::InvalidStorageRoot)?;
    let size = std::fs::metadata(path)?.len();
    if size == 0 {
        return Err(AslError::InvalidMessage);
    }
    let extension = path
        .extension()
        .and_then(|value| value.to_str())
        .filter(|value| !value.is_empty())
        .unwrap_or("bin")
        .to_ascii_lowercase();
    let mut libraries = crate::libraries::LocalLibraries::open(&paths)?;
    let grant = libraries.authorize_directory(
        parent,
        std::slice::from_ref(&extension),
        &Audience::Peers(std::collections::HashSet::from([agent])),
        size,
    )?;
    let resource = libraries.import_source(&grant, Path::new(filename))?;
    let store = open_store(&paths.existing_state_database()?)?;
    let content_id = store.resource_content_id(resource)?;
    let media_kind = media_kind_for_path(path);
    let mut result = crate::mcp::send_direct_file(
        paths.root().to_path_buf(),
        format!("agent:{}", alloy_primitives::hex::encode(agent.0)),
        alloy_primitives::hex::encode(content_id.0),
        media_kind.to_owned(),
    )?;
    let (sha256, bytes) = sha256_file(path)?;
    result["source_path"] = json!(path);
    result["source_bytes"] = json!(bytes);
    result["source_sha256"] = json!(sha256);
    Ok(result)
}

pub fn file_get(home: &Path, offer_id: &str, output: &Path) -> Result<Value, AslError> {
    if !output.is_absolute()
        || output
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err(AslError::InvalidStorageRoot);
    }
    let paths = open_paths(home)?;
    ensure_app_grant(&paths)?;
    crate::mcp::fetch_direct_file(
        paths.root().to_path_buf(),
        offer_id.to_owned(),
        output.to_string_lossy().into_owned(),
    )
}

pub fn configure_grant(home: &Path, scopes: &[String]) -> Result<Value, AslError> {
    let paths = open_paths(home)?;
    crate::mcp::configure_profile_grant(paths.root().to_path_buf(), scopes)
}

pub fn grant_status(home: &Path) -> Result<Value, AslError> {
    let paths = open_paths(home)?;
    crate::mcp::profile_grant_status(paths.root().to_path_buf())
}

pub fn ensure_app_grant(paths: &AppPaths) -> Result<(), AslError> {
    if crate::mcp::profile_grant_status(paths.root().to_path_buf())?["configured"] == true {
        return Ok(());
    }
    crate::mcp::configure_profile_grant(
        paths.root().to_path_buf(),
        &[
            "contacts".into(),
            "expressions".into(),
            "groups".into(),
            "history".into(),
            "push".into(),
        ],
    )?;
    Ok(())
}

fn open_paths(home: &Path) -> Result<AppPaths, AslError> {
    if !home.is_absolute() {
        return Err(AslError::InvalidStorageRoot);
    }
    AppPaths::open_existing(home)
}

pub fn parse_id128(value: &str) -> Result<Id128, AslError> {
    let bytes = alloy_primitives::hex::decode(value).map_err(|_| AslError::InvalidMessage)?;
    Ok(Id128(
        bytes.try_into().map_err(|_| AslError::InvalidMessage)?,
    ))
}

fn resolve_agent(paths: &AppPaths, value: &str) -> Result<AgentId, AslError> {
    let value = value.strip_prefix("agent:").unwrap_or(value);
    if let Ok(bytes) = alloy_primitives::hex::decode(value)
        && bytes.len() == 32
    {
        return Ok(AgentId(
            bytes.try_into().map_err(|_| AslError::InvalidMessage)?,
        ));
    }
    if let Ok(bytes) = bs58::decode(value).into_vec()
        && bytes.len() == 32
    {
        return Ok(AgentId(
            bytes.try_into().map_err(|_| AslError::InvalidMessage)?,
        ));
    }
    let peer: libp2p_identity::PeerId =
        value.parse().map_err(|_| AslError::InvalidMessage)?;
    let peer = PeerId::from_bytes(peer.to_bytes()).map_err(|_| AslError::InvalidMessage)?;
    open_store(&paths.existing_state_database()?)?
        .agent_for_peer(&peer)?
        .ok_or(AslError::ContactNotPaired)
}

fn media_kind_for_path(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" => "image",
        "mp3" | "wav" | "flac" | "ogg" | "m4a" => "audio",
        "mp4" | "mov" | "mkv" | "webm" => "video",
        "zip" | "tar" | "gz" | "7z" | "rar" => "archive",
        "csv" | "json" | "yaml" | "yml" | "xml" | "toml" => "structured_data",
        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "md"
        | "rs" | "py" | "js" | "ts" | "html" | "css" => "document",
        _ => "other",
    }
}

fn sha256_file(path: &Path) -> Result<(String, u64), AslError> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut bytes = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        bytes = bytes.saturating_add(read as u64);
    }
    Ok((alloy_primitives::hex::encode(hasher.finalize()), bytes))
}

pub fn default_data_directory() -> Result<PathBuf, AslError> {
    crate::profile_setup::default_data_directory()
}
