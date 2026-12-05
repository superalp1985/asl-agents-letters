use std::{
    env::{self, VarError},
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use alloy_primitives::hex;
use asl_agent::QueryScope;
use asl_types::{error::AslError, ids::Id128};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

const KEY_VAR: &str = "ASL_MCP_KEY";
const RECOVERY_KEY_VAR: &str = "ASL_MCP_RECOVERY_KEY";
const RECOVERY_RESULTS_VAR: &str = "ASL_MCP_RECOVERY_RESULTS";
const SCOPE_VAR: &str = "ASL_MCP_SCOPE";
const INBOX_VAR: &str = "ASL_MCP_INBOX_GRANT";
const AGENT_PUSH_VAR: &str = "ASL_MCP_AGENT_PUSH";
const EXPRESSIONS_VAR: &str = "ASL_MCP_EXPRESSIONS";
const GROUPS_VAR: &str = "ASL_MCP_GROUPS";
const HISTORY_VAR: &str = "ASL_MCP_HISTORY";
const CONTACTS_VAR: &str = "ASL_MCP_CONTACTS";
const GRANT_FILE: &str = "state/mcp-grant-v1.json";

pub(super) type Key = Zeroizing<[u8; 32]>;

pub(crate) struct HostGrant {
    pub(super) key: Key,
    pub(super) recovery_key: Option<Key>,
    pub(super) recovery_results: bool,
    pub(super) scope: QueryScope,
    pub(super) inbox: Option<Id128>,
    pub(super) agent_push: bool,
    pub(super) expressions: bool,
    pub(super) groups_admin: bool,
    pub(super) act_history: bool,
    pub(super) contacts_manage: bool,
}

impl HostGrant {
    pub fn from_environment() -> Result<Option<Self>, AslError> {
        let key = client_key()?;
        if key.is_none() {
            // MCP variables on the Core process without a host key must not
            // make Core exit. They are ignored until `asl mcp grant` creates
            // the persistent profile grant.
            return Ok(None);
        }
        let recovery_key = read_key(RECOVERY_KEY_VAR)?;
        let recovery_results = match optional_var(RECOVERY_RESULTS_VAR)?.as_deref() {
            None | Some("0") => false,
            Some("1") if recovery_key.is_some() => true,
            _ => return Err(AslError::InvalidPolicyState),
        };
        if let Some(recovery_key) = &recovery_key
            && blake3::hash(recovery_key.as_ref())
                == blake3::hash(key.as_deref().ok_or(AslError::InvalidPolicyState)?)
        {
            return Err(AslError::InvalidPolicyState);
        }
        let scope = optional_var(SCOPE_VAR)?;
        let inbox = optional_var(INBOX_VAR)?;
        let push = optional_var(AGENT_PUSH_VAR)?;
        let expressions = optional_var(EXPRESSIONS_VAR)?;
        let groups = optional_var(GROUPS_VAR)?;
        let history = optional_var(HISTORY_VAR)?;
        let contacts = optional_var(CONTACTS_VAR)?;
        match (
            key,
            scope.as_deref(),
            inbox,
            push.as_deref(),
            expressions.as_deref(),
            groups.as_deref(),
            history.as_deref(),
            contacts.as_deref(),
        ) {
            (None, _, _, _, _, _, _, _) => Ok(None),
            (Some(key), Some(scope), inbox, push, expressions, groups, history, contacts) => {
                Ok(Some(Self {
                    key,
                    recovery_key,
                    recovery_results,
                    scope: match scope {
                        "contacts_only" => QueryScope::ContactsOnly,
                        "public" | "all" => QueryScope::Public,
                        _ => return Err(AslError::InvalidPolicyState),
                    },
                    inbox: inbox
                        .as_deref()
                        .map(|id| decode(id).map(Id128))
                        .transpose()?,
                    agent_push: match push {
                        None | Some("0") => false,
                        Some("1") => true,
                        _ => return Err(AslError::InvalidPolicyState),
                    },
                    expressions: match expressions {
                        None => false,
                        Some("send") => true,
                        _ => return Err(AslError::InvalidPolicyState),
                    },
                    groups_admin: match groups {
                        None | Some("none") => false,
                        Some("admin") => true,
                        _ => return Err(AslError::InvalidPolicyState),
                    },
                    act_history: match history {
                        None | Some("none") => false,
                        Some("read") => true,
                        _ => return Err(AslError::InvalidPolicyState),
                    },
                    contacts_manage: match contacts {
                        None | Some("none") => false,
                        Some("manage") => true,
                        _ => return Err(AslError::InvalidPolicyState),
                    },
                }))
            }
            _ => Err(AslError::InvalidPolicyState),
        }
    }

    pub fn from_environment_or_profile(root: &Path) -> Result<Option<Self>, AslError> {
        if client_key()?.is_some() {
            return Self::from_environment();
        }
        read_profile_grant(root)
    }
}

pub(super) fn client_key() -> Result<Option<Key>, AslError> {
    read_key(KEY_VAR)
}

pub(super) fn host_key() -> Result<(Option<Key>, bool), AslError> {
    let recovery = read_key(RECOVERY_KEY_VAR)?;
    let legacy = client_key()?;
    match (recovery, legacy) {
        (Some(_), Some(_)) => Err(AslError::InvalidPolicyState),
        (Some(recovery), None) => Ok((Some(recovery), true)),
        (None, legacy) => Ok((legacy, false)),
    }
}

pub(super) fn host_key_for_profile(root: &Path) -> Result<(Option<Key>, bool), AslError> {
    if !root.is_absolute() {
        return Err(AslError::InvalidStorageRoot);
    }
    let (key, recovery) = host_key()?;
    if key.is_some() {
        return Ok((key, recovery));
    }
    if !root.is_dir() {
        return Ok((None, false));
    }
    let grant = read_profile_grant(root)?;
    Ok((
        grant.as_ref().map(|grant| grant.key.clone()),
        grant.is_some_and(|grant| grant.recovery_key.is_some()),
    ))
}

pub(crate) fn configure_profile(root: &Path, scopes: &[String]) -> Result<Value, AslError> {
    let root = absolute_profile(root)?;
    let mut key = read_profile_grant(&root)
        .ok()
        .flatten()
        .map(|grant| grant.key)
        .unwrap_or_else(|| Zeroizing::new(rand::random::<[u8; 32]>()));
    if *key == [0; 32] {
        key = Zeroizing::new(rand::random::<[u8; 32]>());
    }
    let mut grant = HostGrant {
        key,
        recovery_key: None,
        recovery_results: false,
        scope: QueryScope::ContactsOnly,
        inbox: None,
        agent_push: false,
        expressions: false,
        groups_admin: false,
        act_history: false,
        contacts_manage: false,
    };
    for scope in scopes {
        match scope.as_str() {
            "all" => {
                grant.scope = QueryScope::Public;
                grant.agent_push = true;
                grant.expressions = true;
                grant.groups_admin = true;
                grant.act_history = true;
                grant.contacts_manage = true;
            }
            "public" => grant.scope = QueryScope::Public,
            "contacts" | "contacts_only" => {
                grant.scope = QueryScope::ContactsOnly;
                grant.contacts_manage = true;
            }
            "expressions" | "messages" => grant.expressions = true,
            "groups" => grant.groups_admin = true,
            "history" => grant.act_history = true,
            "push" => grant.agent_push = true,
            _ => return Err(AslError::InvalidPolicyState),
        }
    }
    if scopes.is_empty() {
        grant.contacts_manage = true;
    }
    write_profile_grant(&root, &grant)?;
    Ok(profile_grant_json(&root, &grant))
}

pub(crate) fn profile_status(root: &Path) -> Result<Value, AslError> {
    let root = absolute_profile(root)?;
    match read_profile_grant(&root)? {
        Some(grant) => Ok(profile_grant_json(&root, &grant)),
        None => Ok(json!({
            "schema": "asl-mcp-grant-v1",
            "configured": false,
            "path": root.join(GRANT_FILE),
        })),
    }
}

pub(super) fn profile_grant_path(root: &Path) -> PathBuf {
    root.join(GRANT_FILE)
}

fn read_key(name: &str) -> Result<Option<Key>, AslError> {
    let Some(value) = optional_var(name)?.map(Zeroizing::new) else {
        return Ok(None);
    };
    let mut key = Key::new([0; 32]);
    if value.len() != 64
        || hex::decode_to_slice(value.as_bytes(), &mut *key).is_err()
        || *key == [0; 32]
    {
        return Err(AslError::InvalidPolicyState);
    }
    Ok(Some(key))
}

fn optional_var(name: &str) -> Result<Option<String>, AslError> {
    match env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(VarError::NotPresent) => Ok(None),
        Err(VarError::NotUnicode(_)) => Err(AslError::InvalidPolicyState),
    }
}

fn decode<const N: usize>(value: &str) -> Result<[u8; N], AslError> {
    let mut bytes = [0; N];
    if value.len() != 2 * N || hex::decode_to_slice(value, &mut bytes).is_err() {
        return Err(AslError::InvalidPolicyState);
    }
    Ok(bytes)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileGrant {
    schema: String,
    key: String,
    recovery_key: Option<String>,
    scope: String,
    agent_push: bool,
    expressions: bool,
    groups_admin: bool,
    act_history: bool,
    contacts_manage: bool,
    recovery_results: bool,
}

fn read_profile_grant(root: &Path) -> Result<Option<HostGrant>, AslError> {
    let root = absolute_profile(root)?;
    let path = profile_grant_path(&root);
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if bytes.len() > 16 * 1024 {
        return Err(AslError::InvalidPolicyState);
    }
    let stored: ProfileGrant =
        serde_json::from_slice(&bytes).map_err(|_| AslError::InvalidPolicyState)?;
    if stored.schema != "asl-mcp-grant-v1" {
        return Err(AslError::InvalidPolicyState);
    }
    let key = Zeroizing::new(decode::<32>(&stored.key)?);
    if *key == [0; 32] {
        return Err(AslError::InvalidPolicyState);
    }
    let recovery_key = stored
        .recovery_key
        .as_deref()
        .map(decode::<32>)
        .transpose()?
        .map(Zeroizing::new);
    if recovery_key
        .as_ref()
        .is_some_and(|recovery| blake3::hash(recovery.as_ref()) == blake3::hash(key.as_ref()))
    {
        return Err(AslError::InvalidPolicyState);
    }
    Ok(Some(HostGrant {
        key,
        recovery_key,
        recovery_results: stored.recovery_results,
        scope: match stored.scope.as_str() {
            "contacts_only" => QueryScope::ContactsOnly,
            "public" | "all" => QueryScope::Public,
            _ => return Err(AslError::InvalidPolicyState),
        },
        inbox: None,
        agent_push: stored.agent_push,
        expressions: stored.expressions,
        groups_admin: stored.groups_admin,
        act_history: stored.act_history,
        contacts_manage: stored.contacts_manage,
    }))
}

fn write_profile_grant(root: &Path, grant: &HostGrant) -> Result<(), AslError> {
    let path = profile_grant_path(root);
    let parent = path.parent().ok_or(AslError::InvalidStorageRoot)?;
    fs::create_dir_all(parent)?;
    let stored = ProfileGrant {
        schema: "asl-mcp-grant-v1".into(),
        key: hex::encode(grant.key.as_ref()),
        recovery_key: grant
            .recovery_key
            .as_ref()
            .map(|key| hex::encode(key.as_ref())),
        scope: match grant.scope {
            QueryScope::ContactsOnly => "contacts_only",
            QueryScope::Public => "public",
        }
        .into(),
        agent_push: grant.agent_push,
        expressions: grant.expressions,
        groups_admin: grant.groups_admin,
        act_history: grant.act_history,
        contacts_manage: grant.contacts_manage,
        recovery_results: grant.recovery_results,
    };
    let mut bytes = serde_json::to_vec_pretty(&stored).map_err(|_| AslError::InvalidPolicyState)?;
    bytes.push(b'\n');
    let staging = path.with_extension(format!("{:032x}.tmp", rand::random::<u128>()));
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut output = options.open(&staging)?;
    if let Err(error) = output.write_all(&bytes).and_then(|()| output.sync_all()) {
        drop(output);
        let _ = fs::remove_file(&staging);
        return Err(error.into());
    }
    drop(output);
    if path.try_exists()? {
        fs::remove_file(&path)?;
    }
    if let Err(error) = fs::rename(&staging, &path) {
        let _ = fs::remove_file(&staging);
        return Err(error.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn profile_grant_json(root: &Path, grant: &HostGrant) -> Value {
    json!({
        "schema": "asl-mcp-grant-v1",
        "configured": true,
        "path": profile_grant_path(root),
        "scope": match grant.scope {
            QueryScope::ContactsOnly => "contacts_only",
            QueryScope::Public => "public",
        },
        "agent_push": grant.agent_push,
        "expressions": grant.expressions,
        "groups_admin": grant.groups_admin,
        "act_history": grant.act_history,
        "contacts_manage": grant.contacts_manage,
    })
}

fn absolute_profile(root: &Path) -> Result<PathBuf, AslError> {
    if !root.is_absolute() || !root.is_dir() {
        return Err(AslError::InvalidStorageRoot);
    }
    Ok(root.canonicalize()?)
}
