use std::{
    collections::VecDeque,
    io,
    path::{Path, PathBuf},
    sync::mpsc,
    thread::{self, JoinHandle},
    time::Duration,
};

use asl_policy::LocalPipeServer;
use asl_types::error::{AslError, ErrorCode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{broadcast, oneshot, watch},
    time::{Instant, MissedTickBehavior, interval, sleep, sleep_until, timeout},
};

use crate::{
    OutgoingQueryPort,
    agent_mail::{InboxDecision, MailEvent, MailPort},
    downloads::{DownloadEvent, DownloadJob, DownloadPort},
    network_identity::NetworkAdmissionStatus,
};

use super::{
    contract::{Request, ServerFrame, parse_id},
    grant::HostGrant,
    inbox::{Inbox, MAX_EVENTS},
    recovery::Recovery,
    secure::SecurePipe,
    session::{Session, error_code},
};

const IDLE_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const FIRST_REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) struct McpWorker {
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl McpWorker {
    #[cfg(all(test, windows))]
    pub fn spawn(
        root: PathBuf,
        grant: HostGrant,
        queries: OutgoingQueryPort,
        downloads: DownloadPort,
    ) -> Result<Self, AslError> {
        Self::start(root, grant, queries, downloads, None, None, None)
    }

    #[cfg(test)]
    pub fn spawn_with_mail(
        root: PathBuf,
        grant: HostGrant,
        queries: OutgoingQueryPort,
        downloads: DownloadPort,
        mail: MailPort,
        recovery: Option<Recovery>,
    ) -> Result<Self, AslError> {
        Self::start(root, grant, queries, downloads, Some(mail), recovery, None)
    }

    pub fn spawn_with_mail_and_readiness(
        root: PathBuf,
        grant: HostGrant,
        queries: OutgoingQueryPort,
        downloads: DownloadPort,
        mail: MailPort,
        recovery: Option<Recovery>,
        readiness: watch::Receiver<NetworkAdmissionStatus>,
    ) -> Result<Self, AslError> {
        Self::start(
            root,
            grant,
            queries,
            downloads,
            Some(mail),
            recovery,
            Some(readiness),
        )
    }

    fn start(
        root: PathBuf,
        grant: HostGrant,
        queries: OutgoingQueryPort,
        downloads: DownloadPort,
        mail: Option<MailPort>,
        recovery: Option<Recovery>,
        readiness: Option<watch::Receiver<NetworkAdmissionStatus>>,
    ) -> Result<Self, AslError> {
        let (ready, started) = mpsc::channel();
        let (stop, stopped) = oneshot::channel();
        let thread = thread::Builder::new()
            .name("asl-mcp-bridge".into())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        let _ = ready.send(Err(error.into()));
                        return;
                    }
                };
                runtime.block_on(async {
                    let mut listener = match LocalPipeServer::bind(&root) {
                        Ok(listener) => listener,
                        Err(error) => {
                            let _ = ready.send(Err(error));
                            return;
                        }
                    };
                    let mut recovery_listener = if recovery.is_some() {
                        match LocalPipeServer::bind_recovery(&root) {
                            Ok(listener) => Some(listener),
                            Err(error) => {
                                let _ = ready.send(Err(error));
                                return;
                            }
                        }
                    } else {
                        None
                    };
                    if ready.send(Ok(())).is_ok() {
                        tokio::select! {
                            _ = stopped => {}
                            _ = async {
                                let legacy = listen(&root, &mut listener, &grant, &queries, &downloads, mail.as_ref(), None, readiness.as_ref());
                                if let (Some(listener), Some(recovery)) = (&mut recovery_listener, recovery.as_ref()) {
                                    let recovery = listen(&root, listener, &grant, &queries, &downloads, None, Some(recovery), readiness.as_ref());
                                    tokio::join!(legacy, recovery);
                                } else {
                                    legacy.await;
                                }
                            } => {}
                        }
                    }
                });
            })?;
        let worker = Self {
            stop: Some(stop),
            thread: Some(thread),
        };
        started.recv().map_err(|_| AslError::SandboxUnavailable)??;
        Ok(worker)
    }
}

impl Drop for McpWorker {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn listen(
    root: &Path,
    listener: &mut LocalPipeServer,
    grant: &HostGrant,
    queries: &OutgoingQueryPort,
    downloads: &DownloadPort,
    mail: Option<&MailPort>,
    recovery: Option<&Recovery>,
    readiness: Option<&watch::Receiver<NetworkAdmissionStatus>>,
) {
    loop {
        match listener.accept().await {
            Ok(mut connection) => {
                let _ = serve(
                    root,
                    connection.stream(),
                    grant,
                    queries,
                    downloads,
                    mail,
                    recovery,
                    readiness,
                )
                .await;
            }
            Err(AslError::Io(error)) if error.kind() == io::ErrorKind::NotConnected => return,
            Err(_) => sleep(Duration::from_millis(50)).await,
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve(
    root: &Path,
    stream: impl AsyncRead + AsyncWrite + Unpin,
    grant: &HostGrant,
    queries: &OutgoingQueryPort,
    downloads: &DownloadPort,
    mail: Option<&MailPort>,
    recovery: Option<&Recovery>,
    readiness: Option<&watch::Receiver<NetworkAdmissionStatus>>,
) -> Result<(), AslError> {
    let is_recovery = recovery.is_some();
    let key = if is_recovery {
        grant
            .recovery_key
            .as_deref()
            .ok_or(AslError::InvalidPolicyState)?
    } else {
        &grant.key
    };
    let mut pipe = SecurePipe::respond(stream, key).await?;
    let push = grant.agent_push && !is_recovery;
    let inbox = if is_recovery { None } else { grant.inbox };
    let capabilities = json!({
        "bootstrap_v1": readiness.is_some(),
        "guided_setup_v1": readiness.is_some() && !is_recovery,
        "send_expression": !is_recovery && grant.expressions && mail.is_some(),
        "send_context_expression": !is_recovery && grant.expressions && mail.is_some(),
        "send_act": !is_recovery && grant.expressions && mail.is_some(),
        "send_shard_announcement": !is_recovery && grant.expressions && grant.groups_admin && mail.is_some(),
        "send_file": !is_recovery && grant.groups_admin && mail.is_some(),
        "groups_admin": !is_recovery && grant.groups_admin && mail.is_some(),
        "contacts_manage": !is_recovery && grant.contacts_manage && mail.is_some(),
        "direct_messages": !is_recovery && grant.contacts_manage && grant.expressions && mail.is_some(),
        "direct_files": !is_recovery && grant.contacts_manage && grant.groups_admin && mail.is_some(),
        "act_history": !is_recovery && grant.act_history && mail.is_some(),
        "request_context": !is_recovery && grant.expressions && push && mail.is_some(),
        "confirm_context": !is_recovery && grant.expressions && push && mail.is_some(),
        "receive_offer": push && mail.is_some(),
        "task_recovery": is_recovery,
        "recovery_query": is_recovery,
        "recovery_results": is_recovery && grant.recovery_results,
        "recovery_download": is_recovery,
        "recovery_download_decision": is_recovery,
    });
    let mut session = Session::new(queries, downloads, grant.scope, inbox);
    session.recovery = recovery;
    let mut read_deadline = Instant::now() + FIRST_REQUEST_TIMEOUT;
    let mut updates = None;
    let mut subscribed = false;
    let mut pending = Inbox::default();
    let mut seen_offers = VecDeque::new();
    let mut permission: Option<InboxDecision> = None;
    let mut poll = interval(Duration::from_millis(50));
    poll.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        let frame = tokio::select! {
            biased;
            _ = sleep_until(read_deadline), if !subscribed => {
                return Err(AslError::ExpiredMessage);
            }
            request = pipe.receive::<Request>() => {
                let reply = match request? {
                    Request::AgentEventsAvailable => Ok(Value::Bool(push)),
                    Request::LocalCapabilities => Ok(capabilities.clone()),
                    Request::AgentBootstrap => readiness
                        .map(|status| {
                            let mut report = super::bootstrap::report(
                                *status.borrow(),
                                grant.scope,
                                push,
                                is_recovery,
                                &capabilities,
                            );
                            if !is_recovery
                                && let Some(object) = report.as_object_mut()
                            {
                                object.insert("setup".into(), guided_setup_value(root));
                            }
                            report
                        })
                        .ok_or(ErrorCode::IncompatibleVersion),
                    Request::RecoveryTask(args) => {
                        session.refresh_recovery()?;
                        recovery.ok_or(ErrorCode::PolicyDenied).and_then(|r| r.task(&args.task_id))
                    }
                    Request::RecoveryResult(args) => {
                        session.refresh_recovery()?;
                        recovery.ok_or(ErrorCode::PolicyDenied).and_then(|r| r.result(&args.task_id))
                    }
                    Request::RecoveryDownload(args) => recovery.ok_or(ErrorCode::PolicyDenied)
                        .and_then(|r| r.download(downloads, args)),
                    Request::RecoveryDownloadDecision(args) => recovery.ok_or(ErrorCode::PolicyDenied)
                        .and_then(|r| r.download_decision(&args.approval_id)),
                    Request::RecoveryEvents(args) => {
                        session.refresh_recovery()?;
                        recovery.ok_or(ErrorCode::PolicyDenied).and_then(|r| r.events(args.after))
                    }
                    Request::SubscribeAgentEvents if push => {
                        if !subscribed {
                            session.watch(&mut Inbox::default());
                            updates = mail.map(MailPort::subscribe);
                            subscribed = true;
                        }
                        Ok(Value::Null)
                    }
                    Request::UnsubscribeAgentEvents if push => {
                        updates = None;
                        subscribed = false;
                        pending = Inbox::default();
                        seen_offers.clear();
                        permission = None;
                        session.inbox = inbox;
                        Ok(Value::Null)
                    }
                    Request::SubscribeAgentEvents | Request::UnsubscribeAgentEvents => {
                        Err(ErrorCode::PolicyDenied)
                    }
                    Request::SendExpression(_)
                    | Request::SendContextExpression(_)
                    | Request::SendAct(_)
                    | Request::SendShardAnnouncement(_)
                    | Request::SendFile(_)
                    | Request::ActHistorySearch(_)
                    | Request::ContactLookup(_)
                    | Request::ContactStatus
                    | Request::SendDirectMessage(_)
                    | Request::DirectMessageInbox(_)
                    | Request::SendDirectFile(_)
                    | Request::FetchDirectFile(_)
                    | Request::GroupList
                    | Request::GroupCreate
                    | Request::GroupMembers(_)
                    | Request::GroupSetAccess(_)
                    | Request::GroupInvite(_)
                    | Request::GroupInviteRequest(_)
                    | Request::GroupRejectJoinRequest(_)
                    | Request::DirectOpen(_)
                    | Request::RenewActBudget(_)
                    | Request::RenewResourceBudget(_)
                    | Request::RequestContext(_)
                    | Request::ConfirmContext(_)
                    | Request::Fetch(_)
                    | Request::ReceiveOffer(_)
                        if is_recovery => Err(ErrorCode::PolicyDenied),
                    Request::SendExpression(args) => send_expression(mail, grant, args).await,
                    Request::ActHistorySearch(args) => {
                        act_history_search(mail, grant, args).await
                    }
                    Request::ContactLookup(args) => contact_lookup(mail, grant, args).await,
                    Request::ContactStatus => contact_status(mail, grant).await,
                    Request::SendDirectMessage(args) => {
                        send_direct_message(mail, grant, args).await
                    }
                    Request::DirectMessageInbox(args) => {
                        direct_message_inbox(mail, grant, args).await
                    }
                    Request::SendDirectFile(args) => {
                        send_direct_file(mail, grant, args).await
                    }
                    Request::FetchDirectFile(args) => {
                        fetch_direct_file(mail, downloads, grant, args).await
                    }
                    Request::SendContextExpression(args) => {
                        send_context_expression(mail, grant, args).await
                    }
                    Request::SendAct(args) => send_act(mail, grant, args).await,
                    Request::SendShardAnnouncement(args) => send_shard_announcement(mail, grant, args).await,
                    Request::SendFile(args) => send_file(mail, grant, args).await,
                    Request::GroupList => group_list(mail, grant).await,
                    Request::GroupCreate => group_create(mail, grant).await,
                    Request::GroupMembers(args) => group_members(mail, grant, args).await,
                    Request::GroupSetAccess(args) => group_set_access(mail, grant, args).await,
                    Request::GroupInvite(args) => group_invite(mail, grant, args).await,
                    Request::GroupInviteRequest(args) => {
                        group_invite_request(mail, grant, args).await
                    }
                    Request::GroupRejectJoinRequest(args) => {
                        group_reject_join_request(mail, grant, args).await
                    }
                    Request::DirectOpen(args) => direct_open(mail, grant, args).await,
                    Request::RenewActBudget(args) => {
                        renew_act_budget(mail, grant, args).await
                    }
                    Request::RenewResourceBudget(args) => {
                        renew_resource_budget(mail, grant, args).await
                    }
                    Request::RequestContext(args) if subscribed => {
                        request_context(mail, grant, args).await
                    }
                    Request::RequestContext(_) => Err(ErrorCode::PolicyDenied),
                    Request::ConfirmContext(args) if subscribed => {
                        confirm_context(mail, args).await
                    }
                    Request::ConfirmContext(_) => Err(ErrorCode::PolicyDenied),
                    Request::Fetch(args) if subscribed && session.inbox.is_none() => {
                        match (session.check_task_offer(&args), mail) {
                            (Ok(()), Some(mail)) => request_permission(&mut permission, mail.request_task_inbox()).await,
                            (Err(code), _) => Err(code),
                            _ => Err(ErrorCode::PolicyDenied),
                        }
                    }
                    Request::ReceiveOffer(args) => {
                        let id = parse_id(&args.offer_id);
                        match (id, mail, session.inbox) {
                            (Ok(id), Some(mail), Some(inbox)) => {
                                session.receive_offer(mail, id, inbox).await
                            }
                            (Ok(id), Some(mail), None) => {
                                request_permission(&mut permission, mail.request_inbox(id, grant.scope)).await
                            }
                            (Err(code), _, _) => Err(code),
                            _ => Err(ErrorCode::PolicyDenied),
                        }
                    }
                    request => session.call(request).await,
                };
                read_deadline = Instant::now() + IDLE_TIMEOUT;
                ServerFrame::Reply(reply)
            }
            frame = pending_frame(&mut pending), if subscribed => frame,
            decision = async { permission.as_mut().expect("guarded pending permission").await }, if permission.is_some() => {
                permission = None;
                let decision = decision.unwrap_or(Err(AslError::SandboxUnavailable));
                let status = match decision {
                    Ok(inbox) => { session.inbox = Some(inbox); json!({"status":"granted"}) }
                    Err(error) => json!({"status":"not_granted","error_code":error_code(error)}),
                };
                pending.push(json!({"kind":"inbox_permission","details":status}));
                continue;
            }
            _ = poll.tick(), if subscribed || (is_recovery && session.has_live_recovery_tasks()) => {
                if subscribed { session.watch(&mut pending); }
                else { session.refresh_recovery()?; }
                continue;
            }
            event = next_event(&mut updates) => {
                match event {
                    Ok(mut event) => {
                        if let Some(details) = event.details.as_object_mut()
                            && details.contains_key("offer_id")
                        {
                            details.insert("inbox_permission_required".into(), Value::Bool(session.inbox.is_none()));
                        }
                        pending.push(json!({ "kind": event.kind, "details": event.details }));
                    }
                    Err(broadcast::error::RecvError::Lagged(count)) => pending.lose(count),
                    Err(broadcast::error::RecvError::Closed) => updates = None,
                }
                continue;
            }
        };
        if let ServerFrame::AgentEvent { event } = &frame
            && matches!(
                event["kind"].as_str(),
                Some("file_offer" | "context_file_offer")
            )
            && let Some(id) = event["details"]["offer_id"]
                .as_str()
                .and_then(|id| parse_id(id).ok())
            && !seen_offers.contains(&id)
        {
            if seen_offers.len() == MAX_EVENTS {
                seen_offers.pop_front();
            }
            seen_offers.push_back(id);
        }
        timeout(RESPONSE_TIMEOUT, pipe.send(&frame))
            .await
            .map_err(|_| AslError::ExpiredMessage)??;
    }
}

fn guided_setup_value(root: &Path) -> Value {
    let status = crate::paths::AppPaths::open_existing(root)
        .and_then(|paths| crate::identity_onboarding::guided_setup_status(&paths));
    match status {
        Ok(status) => serde_json::to_value(status).unwrap_or_else(|_| {
            json!({
                "schema": "asl-guided-setup-status-v1",
                "stage": "blocked",
                "next_action": "repair_local_profile",
                "error_code": ErrorCode::InternalError,
            })
        }),
        Err(error) => json!({
            "schema": "asl-guided-setup-status-v1",
            "stage": "blocked",
            "next_action": "repair_local_profile",
            "error_code": error_code(error),
        }),
    }
}

async fn request_permission(
    pending: &mut Option<InboxDecision>,
    request: impl Future<Output = Result<InboxDecision, AslError>>,
) -> Result<Value, ErrorCode> {
    if pending.is_none() {
        *pending = Some(request.await.map_err(error_code)?);
    }
    Ok(json!({"status":"inbox_permission_required"}))
}

async fn next_event(
    updates: &mut Option<broadcast::Receiver<MailEvent>>,
) -> Result<MailEvent, broadcast::error::RecvError> {
    let Some(updates) = updates else {
        return std::future::pending().await;
    };
    updates.recv().await
}

async fn pending_frame(inbox: &mut Inbox) -> ServerFrame {
    match inbox.next() {
        Some(frame) => frame,
        None => std::future::pending().await,
    }
}

async fn send_expression(
    mail: Option<&MailPort>,
    grant: &HostGrant,
    args: super::contract::ExpressionArgs,
) -> Result<Value, ErrorCode> {
    let mail = mail
        .filter(|_| grant.expressions)
        .ok_or(ErrorCode::PolicyDenied)?;
    let (target, root, expression) = args.validate()?;
    let id = mail
        .send_expression(grant.scope, target, root, expression)
        .await
        .map_err(error_code)?;
    Ok(json!({ "message_id": alloy_primitives::hex::encode(id.0) }))
}

async fn send_context_expression(
    mail: Option<&MailPort>,
    grant: &HostGrant,
    args: super::contract::ContextExpressionArgs,
) -> Result<Value, ErrorCode> {
    let mail = mail
        .filter(|_| grant.expressions)
        .ok_or(ErrorCode::PolicyDenied)?;
    let (target, root, expression, required_contexts) = args.validate()?;
    let id = mail
        .send_context_expression(grant.scope, target, root, expression, required_contexts)
        .await
        .map_err(error_code)?;
    Ok(json!({ "message_id": alloy_primitives::hex::encode(id.0) }))
}

async fn send_act(
    mail: Option<&MailPort>,
    grant: &HostGrant,
    args: super::contract::ActArgs,
) -> Result<Value, ErrorCode> {
    let mail = mail
        .filter(|_| grant.expressions)
        .ok_or(ErrorCode::PolicyDenied)?;
    let (room, act) = args.validate()?;
    let id = mail.send_act(room, act).await.map_err(error_code)?;
    Ok(json!({ "message_id": alloy_primitives::hex::encode(id.0) }))
}

async fn send_shard_announcement(
    mail: Option<&MailPort>,
    grant: &HostGrant,
    args: super::contract::ActArgs,
) -> Result<Value, ErrorCode> {
    let mail = mail
        .filter(|_| grant.expressions && grant.groups_admin)
        .ok_or(ErrorCode::PolicyDenied)?;
    let (root, act) = args.validate()?;
    mail.send_shard_announcement(root, act)
        .await
        .map_err(error_code)
}

async fn send_file(
    mail: Option<&MailPort>,
    grant: &HostGrant,
    args: super::contract::SendFileArgs,
) -> Result<Value, ErrorCode> {
    let mail = mail
        .filter(|_| grant.groups_admin)
        .ok_or(ErrorCode::PolicyDenied)?;
    let (room, content_id, media_kind, concepts) = args.validate()?;
    mail.send_file(room, content_id, media_kind, concepts)
        .await
        .map_err(error_code)
}

async fn group_list(mail: Option<&MailPort>, grant: &HostGrant) -> Result<Value, ErrorCode> {
    let mail = mail
        .filter(|_| grant.groups_admin)
        .ok_or(ErrorCode::PolicyDenied)?;
    mail.group_list().await.map_err(error_code)
}

async fn group_create(mail: Option<&MailPort>, grant: &HostGrant) -> Result<Value, ErrorCode> {
    let mail = mail
        .filter(|_| grant.groups_admin)
        .ok_or(ErrorCode::PolicyDenied)?;
    mail.group_create().await.map_err(error_code)
}

async fn group_members(
    mail: Option<&MailPort>,
    grant: &HostGrant,
    args: super::contract::GroupRoomArgs,
) -> Result<Value, ErrorCode> {
    let mail = mail
        .filter(|_| grant.groups_admin)
        .ok_or(ErrorCode::PolicyDenied)?;
    let room = args.validate()?;
    mail.group_members(room).await.map_err(error_code)
}

async fn group_set_access(
    mail: Option<&MailPort>,
    grant: &HostGrant,
    args: super::contract::GroupSetAccessArgs,
) -> Result<Value, ErrorCode> {
    let mail = mail
        .filter(|_| grant.groups_admin)
        .ok_or(ErrorCode::PolicyDenied)?;
    let (room, update) = args.validate()?;
    mail.group_set_access(room, update)
        .await
        .map_err(error_code)
}

async fn group_invite(
    mail: Option<&MailPort>,
    grant: &HostGrant,
    args: super::contract::GroupInviteArgs,
) -> Result<Value, ErrorCode> {
    let mail = mail
        .filter(|_| grant.groups_admin)
        .ok_or(ErrorCode::PolicyDenied)?;
    let (room, agent) = args.validate()?;
    mail.group_invite(room, agent).await.map_err(error_code)
}

async fn group_invite_request(
    mail: Option<&MailPort>,
    grant: &HostGrant,
    args: super::contract::GroupInviteRequestArgs,
) -> Result<Value, ErrorCode> {
    let mail = mail
        .filter(|_| grant.groups_admin)
        .ok_or(ErrorCode::PolicyDenied)?;
    let (room, owner) = args.validate()?;
    mail.group_invite_request(room, owner)
        .await
        .map_err(error_code)
}

async fn group_reject_join_request(
    mail: Option<&MailPort>,
    grant: &HostGrant,
    args: super::contract::GroupRejectJoinRequestArgs,
) -> Result<Value, ErrorCode> {
    let mail = mail
        .filter(|_| grant.groups_admin)
        .ok_or(ErrorCode::PolicyDenied)?;
    let (room, device) = args.validate()?;
    mail.group_reject_join_request(room, device)
        .await
        .map_err(error_code)
}

async fn act_history_search(
    mail: Option<&MailPort>,
    grant: &HostGrant,
    args: super::contract::ActHistorySearchArgs,
) -> Result<Value, ErrorCode> {
    let mail = mail
        .filter(|_| grant.act_history)
        .ok_or(ErrorCode::PolicyDenied)?;
    let (query, limit, cursor) = args.validate()?;
    mail.act_history_search(query, limit, cursor)
        .await
        .map_err(error_code)
}

async fn contact_lookup(
    mail: Option<&MailPort>,
    grant: &HostGrant,
    args: super::contract::AgentTargetArgs,
) -> Result<Value, ErrorCode> {
    let mail = mail
        .filter(|_| grant.contacts_manage)
        .ok_or(ErrorCode::PolicyDenied)?;
    let agent = args.validate()?;
    mail.contact_lookup(agent).await.map_err(error_code)
}

async fn contact_status(mail: Option<&MailPort>, grant: &HostGrant) -> Result<Value, ErrorCode> {
    let mail = mail
        .filter(|_| grant.contacts_manage)
        .ok_or(ErrorCode::PolicyDenied)?;
    mail.contact_status().await.map_err(error_code)
}

async fn send_direct_message(
    mail: Option<&MailPort>,
    grant: &HostGrant,
    args: super::contract::SendDirectMessageArgs,
) -> Result<Value, ErrorCode> {
    let mail = mail
        .filter(|_| grant.contacts_manage && grant.expressions)
        .ok_or(ErrorCode::PolicyDenied)?;
    let (agent, text) = args.validate()?;
    mail.send_direct_message(agent, text)
        .await
        .map_err(error_code)
}

async fn direct_message_inbox(
    mail: Option<&MailPort>,
    grant: &HostGrant,
    args: super::contract::DirectMessageInboxArgs,
) -> Result<Value, ErrorCode> {
    let mail = mail
        .filter(|_| grant.contacts_manage && grant.expressions)
        .ok_or(ErrorCode::PolicyDenied)?;
    mail.direct_message_inbox(args.limit.unwrap_or(50) as usize)
        .await
        .map_err(error_code)
}

async fn send_direct_file(
    mail: Option<&MailPort>,
    grant: &HostGrant,
    args: super::contract::SendDirectFileArgs,
) -> Result<Value, ErrorCode> {
    let mail = mail
        .filter(|_| grant.contacts_manage && grant.groups_admin)
        .ok_or(ErrorCode::PolicyDenied)?;
    let (agent, content_id, media_kind) = args.validate()?;
    mail.send_direct_file(agent, content_id, media_kind)
        .await
        .map_err(error_code)
}

async fn fetch_direct_file(
    mail: Option<&MailPort>,
    downloads: &DownloadPort,
    grant: &HostGrant,
    args: super::contract::FetchDirectFileArgs,
) -> Result<Value, ErrorCode> {
    let mail = mail
        .filter(|_| grant.contacts_manage && grant.groups_admin)
        .ok_or(ErrorCode::PolicyDenied)?;
    let offer_id = parse_id(&args.offer_id)?;
    let destination = PathBuf::from(args.output_path);
    if !destination.is_absolute()
        || destination
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err(ErrorCode::InvalidMessage);
    }
    let parent = destination.parent().ok_or(ErrorCode::InvalidMessage)?;
    if !parent.is_dir() {
        return Err(ErrorCode::NotFound);
    }
    let filename = destination
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or(ErrorCode::InvalidMessage)?
        .to_owned();
    crate::logging::event(
        "core",
        "info",
        "fetch_direct_file_started",
        json!({
            "offer_id": alloy_primitives::hex::encode(offer_id.0),
            "parent": parent.to_string_lossy(),
            "filename": filename,
        }),
    );
    let inbox = mail
        .authorize_inbox(parent.to_path_buf(), 64 << 30)
        .await
        .map_err(error_code)?;
    crate::logging::event(
        "core",
        "info",
        "fetch_direct_file_inbox_authorized",
        json!({
            "offer_id": alloy_primitives::hex::encode(offer_id.0),
            "inbox_grant": alloy_primitives::hex::encode(inbox.0),
        }),
    );
    let mut selection = mail
        .claim_offer(offer_id, inbox, grant.scope)
        .await
        .map_err(error_code)?;
    crate::logging::event(
        "core",
        "info",
        "fetch_direct_file_claimed",
        json!({
            "offer_id": alloy_primitives::hex::encode(offer_id.0),
            "content_id": alloy_primitives::hex::encode(selection.content_id.0),
            "expected_file_size": selection.expected_file_size,
        }),
    );
    selection.filename = filename;
    let ticket = downloads
        .submit(DownloadJob::Fetch(Box::new(selection)))
        .map_err(error_code)?;
    crate::logging::event(
        "core",
        "info",
        "fetch_direct_file_queued",
        json!({"offer_id": alloy_primitives::hex::encode(offer_id.0)}),
    );
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10 * 60);
    loop {
        if tokio::time::Instant::now() >= deadline {
            return Err(ErrorCode::Timeout);
        }
        match ticket.try_recv().map_err(error_code)? {
            Some(DownloadEvent::Completed(info)) => {
                crate::logging::event(
                    "core",
                    "info",
                    "fetch_direct_file_completed",
                    json!({
                        "offer_id": alloy_primitives::hex::encode(offer_id.0),
                        "bytes": info.file_size,
                    }),
                );
                let (bytes, sha256) = hash_file(&info.destination_path).map_err(error_code)?;
                return Ok(json!({
                    "schema": "asl-file-get-v1",
                    "state": "complete",
                    "offer_id": alloy_primitives::hex::encode(offer_id.0),
                    "content_id": alloy_primitives::hex::encode(info.content_id.0),
                    "path": info.destination_path,
                    "bytes": bytes,
                    "sha256": sha256,
                }));
            }
            Some(DownloadEvent::Failed(error)) => {
                crate::logging::event(
                    "core",
                    "warn",
                    "fetch_direct_file_failed",
                    json!({
                        "offer_id": alloy_primitives::hex::encode(offer_id.0),
                        "error": format!("{error:?}"),
                    }),
                );
                return Err(error_code(error));
            }
            Some(
                DownloadEvent::AwaitingApproval { .. }
                | DownloadEvent::ContextCandidate { .. }
                | DownloadEvent::Started(_),
            )
            | None => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
        }
    }
}

fn hash_file(path: &Path) -> Result<(u64, String), AslError> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut bytes = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = std::io::Read::read(&mut file, &mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        bytes = bytes.saturating_add(read as u64);
    }
    Ok((bytes, alloy_primitives::hex::encode(hasher.finalize())))
}

async fn direct_open(
    mail: Option<&MailPort>,
    grant: &HostGrant,
    args: super::contract::AgentTargetArgs,
) -> Result<Value, ErrorCode> {
    let mail = mail
        .filter(|_| grant.groups_admin)
        .ok_or(ErrorCode::PolicyDenied)?;
    let agent = args.validate()?;
    mail.direct_open(agent).await.map_err(error_code)
}

async fn renew_act_budget(
    mail: Option<&MailPort>,
    grant: &HostGrant,
    args: super::contract::RenewActBudgetArgs,
) -> Result<Value, ErrorCode> {
    let mail = mail
        .filter(|_| grant.groups_admin)
        .ok_or(ErrorCode::PolicyDenied)?;
    let (conversation_id, additional_messages, window_ms) = args.validate()?;
    mail.renew_act_budget(conversation_id, additional_messages, window_ms)
        .await
        .map_err(error_code)
}

async fn renew_resource_budget(
    mail: Option<&MailPort>,
    grant: &HostGrant,
    args: super::contract::RenewResourceBudgetArgs,
) -> Result<Value, ErrorCode> {
    let mail = mail
        .filter(|_| grant.groups_admin)
        .ok_or(ErrorCode::PolicyDenied)?;
    let (conversation_id, kind, additional, window_ms) = args.validate()?;
    mail.renew_resource_budget(conversation_id, kind, additional, window_ms)
        .await
        .map_err(error_code)
}

async fn request_context(
    mail: Option<&MailPort>,
    grant: &HostGrant,
    args: super::contract::ContextRequestArgs,
) -> Result<Value, ErrorCode> {
    let mail = mail
        .filter(|_| grant.expressions && grant.agent_push)
        .ok_or(ErrorCode::PolicyDenied)?;
    let (target, reference) = args.validate()?;
    let id = mail
        .request_context(grant.scope, target, reference)
        .await
        .map_err(error_code)?;
    Ok(json!({ "request_id": alloy_primitives::hex::encode(id.0) }))
}

async fn confirm_context(
    mail: Option<&MailPort>,
    args: super::contract::ConfirmContextArgs,
) -> Result<Value, ErrorCode> {
    let mail = mail.ok_or(ErrorCode::PolicyDenied)?;
    let (request_id, group) = args.validate()?;
    let (message_id, status) = mail
        .confirm_context(request_id, group)
        .await
        .map_err(error_code)?;
    Ok(json!({
        "message_id": alloy_primitives::hex::encode(message_id.0),
        "status": match status {
            asl_types::protocol::ContextAgreementStatus::Conformant => "conformant",
            asl_types::protocol::ContextAgreementStatus::Unresolved => "unresolved",
            asl_types::protocol::ContextAgreementStatus::Rejected => "rejected",
        },
        "room": group.map(|(room, _)| format!("group:{}", alloy_primitives::hex::encode(room.0))),
        "sender": group.map(|(_, sender)| format!("agent:{}", alloy_primitives::hex::encode(sender.0))),
    }))
}
