mod bootstrap;
mod client;
mod contract;
mod grant;
mod inbox;
mod recovery;
mod secure;
mod server;
mod session;
mod stdio;
#[cfg(test)]
pub(crate) mod test_host;

use std::{path::PathBuf, time::Duration};

use asl_types::error::AslError;

pub(crate) use self::{grant::HostGrant, recovery::Recovery, server::McpWorker};

pub fn configure_profile_grant(
    root: PathBuf,
    scopes: &[String],
) -> Result<serde_json::Value, AslError> {
    grant::configure_profile(&root, scopes)
}

pub fn profile_grant_status(root: PathBuf) -> Result<serde_json::Value, AslError> {
    grant::profile_status(&root)
}

pub fn tool_catalog() -> serde_json::Value {
    let recovery = grant::host_key()
        .map(|(key, recovery)| key.is_some() && recovery)
        .unwrap_or(false);
    serde_json::json!({
        "schema": "asl-mcp-tool-catalog-v1",
        "tools": stdio::catalog(recovery),
    })
}

pub fn send_direct_message(
    root: PathBuf,
    target: String,
    text: String,
) -> Result<serde_json::Value, AslError> {
    let (key, _) = grant::host_key_for_profile(&root)?;
    let key = key.ok_or(AslError::PolicyDenied)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        client::Client::new(root, Some(key), false)
            .call(contract::Request::SendDirectMessage(
                contract::SendDirectMessageArgs { target, text },
            ))
            .await
            .map_err(from_error_code)
    })
}

pub fn send_direct_file(
    root: PathBuf,
    target: String,
    content_id: String,
    media_kind: String,
) -> Result<serde_json::Value, AslError> {
    let (key, _) = grant::host_key_for_profile(&root)?;
    let key = key.ok_or(AslError::PolicyDenied)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        client::Client::new(root, Some(key), false)
            .call(contract::Request::SendDirectFile(
                contract::SendDirectFileArgs {
                    target,
                    content_id,
                    media_kind,
                },
            ))
            .await
            .map_err(from_error_code)
    })
}

pub fn fetch_direct_file(
    root: PathBuf,
    offer_id: String,
    output_path: String,
) -> Result<serde_json::Value, AslError> {
    let (key, _) = grant::host_key_for_profile(&root)?;
    let key = key.ok_or(AslError::PolicyDenied)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        client::Client::new(root, Some(key), false)
            .call(contract::Request::FetchDirectFile(
                contract::FetchDirectFileArgs {
                    offer_id,
                    output_path,
                },
            ))
            .await
            .map_err(from_error_code)
    })
}

fn from_error_code(code: asl_types::error::ErrorCode) -> AslError {
    use asl_types::error::ErrorCode;
    match code {
        ErrorCode::PolicyDenied => AslError::PolicyDenied,
        ErrorCode::ContactNotPaired => AslError::ContactNotPaired,
        ErrorCode::GrantRevoked => AslError::GrantRevoked,
        ErrorCode::NotFound => AslError::NotFound,
        ErrorCode::Timeout => AslError::ExpiredMessage,
        ErrorCode::QuotaExceeded => AslError::QuotaExceeded,
        ErrorCode::IncompatibleVersion => AslError::IncompatibleVersion,
        ErrorCode::Offline => AslError::RouteUnavailable,
        ErrorCode::SandboxUnavailable
        | ErrorCode::Busy
        | ErrorCode::Cancelled
        | ErrorCode::DiskFull
        | ErrorCode::RelayCapacity => AslError::SandboxUnavailable,
        ErrorCode::IntegrityFailed
        | ErrorCode::InvalidMessage
        | ErrorCode::ModelInvalid
        | ErrorCode::ModelUnavailable
        | ErrorCode::InternalError => AslError::InvalidMessage,
    }
}

pub fn run_stdio(root: PathBuf) -> Result<(), AslError> {
    if !root.is_absolute() {
        return Err(AslError::InvalidStorageRoot);
    }
    let (key, recovery) = grant::host_key_for_profile(&root)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(stdio::run(client::Client::new(root, key, recovery)));
    runtime.shutdown_timeout(Duration::from_secs(1));
    result
}
