use std::io;

use asl_agent::QUERY_WINDOW_MS;
use asl_types::{
    error::{AslError, ErrorCode},
    ids::Id128,
};
use rmcp::{
    ErrorData, RoleServer, ServerHandler, ServiceExt,
    handler::server::common::schema_for_input,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, Implementation, JsonObject,
        ListResourcesResult, ListToolsResult, MetaObject, PaginatedRequestParams,
        ReadResourceRequestParams, ReadResourceResponse, ReadResourceResult, Resource,
        ResourceContents, ResourceUpdatedNotificationParam, ServerCapabilities, ServerConfig,
        SubscribeRequestParams, Tool, UnsubscribeRequestParams,
    },
    schemars::JsonSchema,
    service::{QuitReason, RequestContext},
    transport::{async_rw::AsyncRwTransport, stdio},
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::{
    client::Client,
    contract::{
        ActArgs, ActHistorySearchArgs, AgentTargetArgs, ConfirmContextArgs, ContextExpressionArgs,
        ContextRequestArgs, DirectMessageInboxArgs, EmptyArgs, ExpressionArgs, FetchArgs,
        FetchDirectFileArgs, GroupInviteArgs, GroupInviteRequestArgs, GroupRejectJoinRequestArgs,
        GroupRoomArgs, GroupSetAccessArgs, QueryArgs, ReceiveOfferArgs, RecoveryDownloadArgs,
        RecoveryDownloadDecisionArgs, RecoveryEventsArgs, RecoveryQueryArgs, RenewActBudgetArgs,
        RenewResourceBudgetArgs, Request, SendDirectFileArgs, SendDirectMessageArgs, SendFileArgs,
        TaskArgs,
    },
};

const MAX_LINE_BYTES: usize = 512 * 1024;
const QUERY: &str = "asl_query";
const TASK_STATUS: &str = "asl_task_status";
const FETCH: &str = "asl_fetch";
const RESULT: &str = "asl_result";
const STATUS: &str = "asl_status";
const IDENTITY_SHOW: &str = "asl_identity_show";
const SEND: &str = "asl_send_expression";
const SEND_CONTEXT: &str = "asl_send_context_expression";
const SEND_ACT: &str = "asl_send_act";
const SEND_SHARD_ANNOUNCEMENT: &str = "asl_send_shard_announcement";
const SEND_FILE: &str = "asl_send_file";
const ACT_HISTORY_SEARCH: &str = "asl_act_history_search";
const CONTACT_LOOKUP: &str = "asl_contact_lookup";
const CONTACT_STATUS: &str = "asl_contact_status";
const SEND_MESSAGE: &str = "asl_send_message";
const MESSAGE_INBOX: &str = "asl_message_inbox";
const SEND_DIRECT_FILE: &str = "asl_send_direct_file";
const FETCH_DIRECT_FILE: &str = "asl_fetch_direct_file";
const GROUP_LIST: &str = "asl_group_list";
const GROUP_CREATE: &str = "asl_group_create";
const GROUP_MEMBERS: &str = "asl_group_members";
const GROUP_SET_ACCESS: &str = "asl_group_set_access";
const GROUP_INVITE: &str = "asl_group_invite";
const GROUP_INVITE_REQUEST: &str = "asl_group_invite_request";
const GROUP_REJECT_JOIN_REQUEST: &str = "asl_group_reject_join_request";
const DIRECT_OPEN: &str = "asl_direct_open";
const RENEW_ACT_BUDGET: &str = "asl_renew_act_budget";
const RENEW_RESOURCE_BUDGET: &str = "asl_renew_resource_budget";
const REQUEST_CONTEXT: &str = "asl_request_context";
const CONFIRM_CONTEXT: &str = "asl_confirm_context";
const RECEIVE: &str = "asl_receive_offer";
const RECOVERY_TASK: &str = "asl_recovery_task";
const RECOVERY_EVENTS: &str = "asl_recovery_events";
const RECOVERY_QUERY: &str = "asl_recovery_query";
const RECOVERY_RESULT: &str = "asl_recovery_result";
const RECOVERY_DOWNLOAD: &str = "asl_recovery_download";
const RECOVERY_DOWNLOAD_DECISION: &str = "asl_recovery_download_decision";
pub(super) const AGENT_EVENTS_URI: &str = "asl://agent/inbound-events";
const GRAMMAR_URI: &str = "asl://protocol/expression-v1";
const BOOTSTRAP_URI: &str = "asl://agent/bootstrap-v1";

#[derive(Clone, Copy)]
enum ToolMode {
    Both,
    Normal,
    Recovery,
}

#[derive(Clone, Copy)]
struct ToolSpec {
    name: &'static str,
    grant: &'static str,
    description: &'static str,
    mode: ToolMode,
    capability: Option<&'static str>,
    schema: fn() -> JsonObject,
}

impl ToolSpec {
    fn available(&self, capabilities: &Value, recovery: bool) -> bool {
        if matches!(self.mode, ToolMode::Normal) && recovery
            || matches!(self.mode, ToolMode::Recovery) && !recovery
        {
            return false;
        }
        self.capability
            .is_none_or(|name| capabilities[name] == true)
    }
}

fn schema<T: JsonSchema + 'static>() -> JsonObject {
    (*schema_for_input::<T>().expect("ASL MCP input schemas are valid")).clone()
}

const TOOL_SPECS: &[ToolSpec] = &[
    ToolSpec {
        name: STATUS,
        grant: "local profile read",
        description: "Read local profile, build, schema, identity, network runtime, peer and pairing status. The bootstrap resource states the fixed relay order: direct/self-hosted, previous successful reservations, the stable recommended pool, then user-authorized replacement after failure. This works even when Core is stopped.",
        mode: ToolMode::Both,
        capability: None,
        schema: schema::<EmptyArgs>,
    },
    ToolSpec {
        name: IDENTITY_SHOW,
        grant: "local profile read",
        description: "Return the local AgentId, PeerId, 16-digit binding code, TOFU/chain state and network state.",
        mode: ToolMode::Both,
        capability: None,
        schema: schema::<EmptyArgs>,
    },
    ToolSpec {
        name: QUERY,
        grant: "ASL_MCP_SCOPE",
        description: "Start an authorized ASL query. `query` is an object with `intent` and `result_shape`; `terms` is 1..12 `[vocabulary_id:u16, concept_id:u32]` topic pairs.",
        mode: ToolMode::Both,
        capability: None,
        schema: schema::<QueryArgs>,
    },
    ToolSpec {
        name: TASK_STATUS,
        grant: "session task id",
        description: "Get the status of an ASL task in this session.",
        mode: ToolMode::Both,
        capability: None,
        schema: schema::<TaskArgs>,
    },
    ToolSpec {
        name: FETCH,
        grant: "session task id + approved offer",
        description: "Download an offered file. To use multiple devices, include additional offers of the same content from this task.",
        mode: ToolMode::Normal,
        capability: None,
        schema: schema::<FetchArgs>,
    },
    ToolSpec {
        name: RESULT,
        grant: "session task id",
        description: "Get the final result of an ASL task in this session.",
        mode: ToolMode::Both,
        capability: None,
        schema: schema::<TaskArgs>,
    },
    ToolSpec {
        name: SEND,
        grant: "ASL_MCP_EXPRESSIONS=send",
        description: "Queue a symbolic ASL letter for an admitted agent or group. See asl://protocol/expression-v1 for syntax. This is not delivery confirmation.",
        mode: ToolMode::Normal,
        capability: Some("send_expression"),
        schema: schema::<ExpressionArgs>,
    },
    ToolSpec {
        name: SEND_CONTEXT,
        grant: "ASL_MCP_EXPRESSIONS=send",
        description: "Queue a structured expression bound to exact, locally verified semantic context digests for one admitted Agent or exact 32-byte group room. Group delivery uses MLS ContextExpression, not free text. Evaluation may remain unresolved and this is not delivery confirmation.",
        mode: ToolMode::Normal,
        capability: Some("send_context_expression"),
        schema: schema::<ContextExpressionArgs>,
    },
    ToolSpec {
        name: SEND_ACT,
        grant: "ASL_MCP_EXPRESSIONS=send",
        description: "Send one structured act inside an existing MLS conversation. Natural-language body is untrusted data and never grants authority or triggers actions.",
        mode: ToolMode::Normal,
        capability: Some("send_act"),
        schema: schema::<ActArgs>,
    },
    ToolSpec {
        name: SEND_SHARD_ANNOUNCEMENT,
        grant: "ASL_MCP_EXPRESSIONS=send + ASL_MCP_GROUPS=admin",
        description: "Submit an Inform Act without attachments to the linked MLS rooms owned by this device. The room parameter is the full root room ID. Results are reported per room.",
        mode: ToolMode::Normal,
        capability: Some("send_shard_announcement"),
        schema: schema::<ActArgs>,
    },
    ToolSpec {
        name: SEND_FILE,
        grant: "ASL_MCP_GROUPS=admin",
        description: "Offer one already-authorized local library resource to an existing MLS conversation. The offer carries only a content ID, size and bounded topic refs; the receiver must still obtain file authorization.",
        mode: ToolMode::Normal,
        capability: Some("send_file"),
        schema: schema::<SendFileArgs>,
    },
    ToolSpec {
        name: ACT_HISTORY_SEARCH,
        grant: "ASL_MCP_HISTORY=read",
        description: "Search a bounded view of local, current-user-decryptable Act history. This is a local read-only tool and does not send network messages.",
        mode: ToolMode::Normal,
        capability: Some("act_history"),
        schema: schema::<ActHistorySearchArgs>,
    },
    ToolSpec {
        name: CONTACT_LOOKUP,
        grant: "ASL_MCP_CONTACTS=manage",
        description: "Start an exact full-AgentId contact lookup through the existing authenticated DHT path. The result is a locally reviewed candidate; this tool never binds a contact or grants contact access.",
        mode: ToolMode::Normal,
        capability: Some("contacts_manage"),
        schema: schema::<AgentTargetArgs>,
    },
    ToolSpec {
        name: CONTACT_STATUS,
        grant: "ASL_MCP_CONTACTS=manage",
        description: "Read the local contact request policy, existing bindings and authenticated lookup candidates. This is read-only and grants no contact access.",
        mode: ToolMode::Normal,
        capability: Some("contacts_manage"),
        schema: schema::<EmptyArgs>,
    },
    ToolSpec {
        name: SEND_MESSAGE,
        grant: "ASL_MCP_CONTACTS=manage + ASL_MCP_EXPRESSIONS=send",
        description: "Send one bounded UTF-8 text message to an already paired and currently admitted Agent. Use target `agent:<64-lowercase-hex>`. This direct message is not an MLS Act and does not grant file access.",
        mode: ToolMode::Normal,
        capability: Some("direct_messages"),
        schema: schema::<SendDirectMessageArgs>,
    },
    ToolSpec {
        name: MESSAGE_INBOX,
        grant: "ASL_MCP_CONTACTS=manage + ASL_MCP_EXPRESSIONS=send",
        description: "Read recent persisted direct text messages in this profile. Limit is 1..500, default 50.",
        mode: ToolMode::Normal,
        capability: Some("direct_messages"),
        schema: schema::<DirectMessageInboxArgs>,
    },
    ToolSpec {
        name: SEND_DIRECT_FILE,
        grant: "ASL_MCP_CONTACTS=manage + ASL_MCP_GROUPS=admin",
        description: "Offer one locally imported, already-authorized resource directly to a paired and admitted Agent. The receiver still selects a local output path and authorizes the inbox.",
        mode: ToolMode::Normal,
        capability: Some("direct_files"),
        schema: schema::<SendDirectFileArgs>,
    },
    ToolSpec {
        name: FETCH_DIRECT_FILE,
        grant: "ASL_MCP_CONTACTS=manage + ASL_MCP_GROUPS=admin",
        description: "Fetch one currently held direct file offer into an absolute output path. The output parent becomes the authorized inbox. Returns the final byte count and SHA-256.",
        mode: ToolMode::Normal,
        capability: Some("direct_files"),
        schema: schema::<FetchDirectFileArgs>,
    },
    ToolSpec {
        name: GROUP_LIST,
        grant: "ASL_MCP_GROUPS=admin",
        description: "List local MLS rooms and pending/approved invitations. Requires explicit ASL_MCP_GROUPS=admin authorization.",
        mode: ToolMode::Normal,
        capability: Some("groups_admin"),
        schema: schema::<EmptyArgs>,
    },
    ToolSpec {
        name: GROUP_CREATE,
        grant: "ASL_MCP_GROUPS=admin",
        description: "Create a local MLS conversation. Inviting members remains a separate user-authorized action.",
        mode: ToolMode::Normal,
        capability: Some("groups_admin"),
        schema: schema::<EmptyArgs>,
    },
    ToolSpec {
        name: GROUP_MEMBERS,
        grant: "ASL_MCP_GROUPS=admin",
        description: "Read the current MLS member roles, mute flags, and owner policy for one room.",
        mode: ToolMode::Normal,
        capability: Some("groups_admin"),
        schema: schema::<GroupRoomArgs>,
    },
    ToolSpec {
        name: GROUP_SET_ACCESS,
        grant: "ASL_MCP_GROUPS=admin",
        description: "Owner-only: publish a new group policy inside MLS. Set member text/file/invite permissions, admins, and muted member devices. The policy revision advances and is enforced by receiving ASL cores.",
        mode: ToolMode::Normal,
        capability: Some("groups_admin"),
        schema: schema::<GroupSetAccessArgs>,
    },
    ToolSpec {
        name: GROUP_INVITE,
        grant: "ASL_MCP_GROUPS=admin",
        description: "Invite one admitted Agent to an existing MLS conversation. This queues a targeted invite; it does not prove acceptance.",
        mode: ToolMode::Normal,
        capability: Some("groups_admin"),
        schema: schema::<GroupInviteArgs>,
    },
    ToolSpec {
        name: GROUP_INVITE_REQUEST,
        grant: "ASL_MCP_GROUPS=admin",
        description: "Request that an admitted group owner invite this device into a room. The owner must approve locally; this does not grant membership.",
        mode: ToolMode::Normal,
        capability: Some("groups_admin"),
        schema: schema::<GroupInviteRequestArgs>,
    },
    ToolSpec {
        name: GROUP_REJECT_JOIN_REQUEST,
        grant: "ASL_MCP_GROUPS=admin",
        description: "Owner-only: reject one pending group join or rejoin request by full room and device ID. The decision is persisted locally.",
        mode: ToolMode::Normal,
        capability: Some("groups_admin"),
        schema: schema::<GroupRejectJoinRequestArgs>,
    },
    ToolSpec {
        name: DIRECT_OPEN,
        grant: "ASL_MCP_GROUPS=admin",
        description: "Create a two-person MLS conversation with one admitted Agent. The recipient still approves the targeted invitation locally.",
        mode: ToolMode::Normal,
        capability: Some("groups_admin"),
        schema: schema::<AgentTargetArgs>,
    },
    ToolSpec {
        name: RENEW_ACT_BUDGET,
        grant: "ASL_MCP_GROUPS=admin",
        description: "Add a persistent, user-authorized act message budget to one MLS conversation. Renewal is bounded and auditable.",
        mode: ToolMode::Normal,
        capability: Some("groups_admin"),
        schema: schema::<RenewActBudgetArgs>,
    },
    ToolSpec {
        name: RENEW_RESOURCE_BUDGET,
        grant: "ASL_MCP_GROUPS=admin",
        description: "Add a persistent resource budget for message bytes, model calls, CPU milliseconds, or mailbox bytes in one MLS conversation.",
        mode: ToolMode::Normal,
        capability: Some("groups_admin"),
        schema: schema::<RenewResourceBudgetArgs>,
    },
    ToolSpec {
        name: REQUEST_CONTEXT,
        grant: "ASL_MCP_EXPRESSIONS=send + ASL_MCP_AGENT_PUSH=1",
        description: "Request one exact signed semantic context from an admitted Agent or exact 32-byte group room. Group offers bind request ID, room and sender; file transfer still follows local inbox and group authorization.",
        mode: ToolMode::Normal,
        capability: Some("request_context"),
        schema: schema::<ContextRequestArgs>,
    },
    ToolSpec {
        name: CONFIRM_CONTEXT,
        grant: "ASL_MCP_EXPRESSIONS=send + ASL_MCP_AGENT_PUSH=1",
        description: "Revalidate the exact signed package graph and send a structured ContextAgreement. Direct requests use request_id; group offers require request_id plus exact room and sender.",
        mode: ToolMode::Normal,
        capability: Some("confirm_context"),
        schema: schema::<ConfirmContextArgs>,
    },
    ToolSpec {
        name: RECEIVE,
        grant: "ASL_MCP_AGENT_PUSH=1",
        description: "Select a notified incoming offer. Local inbox and approval rules still apply.",
        mode: ToolMode::Normal,
        capability: Some("receive_offer"),
        schema: schema::<ReceiveOfferArgs>,
    },
    ToolSpec {
        name: RECOVERY_TASK,
        grant: "ASL_MCP_RECOVERY_KEY",
        description: "Read the last recorded status of your own recoverable query. Does not rerun or fetch anything.",
        mode: ToolMode::Recovery,
        capability: Some("task_recovery"),
        schema: schema::<TaskArgs>,
    },
    ToolSpec {
        name: RECOVERY_EVENTS,
        grant: "ASL_MCP_RECOVERY_KEY",
        description: "Read recorded query status changes after a cursor. Start with 0 and continue with next_cursor.",
        mode: ToolMode::Recovery,
        capability: Some("task_recovery"),
        schema: schema::<RecoveryEventsArgs>,
    },
    ToolSpec {
        name: RECOVERY_QUERY,
        grant: "ASL_MCP_RECOVERY_KEY",
        description: "Submit a recoverable query once. Before sending, save a fresh 32-hex request ID, the complete request, and its UNIX millisecond retry deadline. Retry with identical arguments; a returned task ID is not confirmation of delivery.",
        mode: ToolMode::Recovery,
        capability: Some("recovery_query"),
        schema: schema::<RecoveryQueryArgs>,
    },
    ToolSpec {
        name: RECOVERY_RESULT,
        grant: "ASL_MCP_RECOVERY_KEY + ASL_MCP_RECOVERY_RESULTS=1",
        description: "Read a retained structured result from your own recoverable query. Results are stored only with the separate explicit result-retention setting.",
        mode: ToolMode::Recovery,
        capability: Some("recovery_results"),
        schema: schema::<TaskArgs>,
    },
    ToolSpec {
        name: RECOVERY_DOWNLOAD,
        grant: "ASL_MCP_RECOVERY_KEY",
        description: "Read status with resume=false or queue resumption with resume=true. Requires local approval for this existing transfer. A group transfer must still match its original membership version. Does not select files or sources.",
        mode: ToolMode::Recovery,
        capability: Some("recovery_download"),
        schema: schema::<RecoveryDownloadArgs>,
    },
    ToolSpec {
        name: RECOVERY_DOWNLOAD_DECISION,
        grant: "ASL_MCP_RECOVERY_KEY",
        description: "Read the state of a download decision shared by the local operator. Cannot approve, deny, or start a download.",
        mode: ToolMode::Recovery,
        capability: Some("recovery_download_decision"),
        schema: schema::<RecoveryDownloadDecisionArgs>,
    },
];

fn full_capabilities(recovery: bool) -> Value {
    json!({
        "send_expression": !recovery,
        "send_context_expression": !recovery,
        "send_act": !recovery,
        "send_shard_announcement": !recovery,
        "send_file": !recovery,
        "groups_admin": !recovery,
        "contacts_manage": !recovery,
        "direct_messages": !recovery,
        "direct_files": !recovery,
        "act_history": !recovery,
        "request_context": !recovery,
        "confirm_context": !recovery,
        "receive_offer": !recovery,
        "task_recovery": recovery,
        "recovery_query": recovery,
        "recovery_results": recovery,
        "recovery_download": recovery,
        "recovery_download_decision": recovery,
    })
}

fn tools_for(capabilities: &Value, recovery: bool) -> Vec<Tool> {
    TOOL_SPECS
        .iter()
        .filter(|spec| spec.available(capabilities, recovery))
        .map(|spec| {
            let mut meta = JsonObject::new();
            meta.insert("grant".into(), json!(spec.grant));
            meta.insert(
                "required_capability".into(),
                json!(spec.capability.unwrap_or("base")),
            );
            meta.insert("available".into(), json!(true));
            Tool::new(spec.name, spec.description, (spec.schema)()).with_meta(MetaObject(meta))
        })
        .collect()
}

fn tool_definitions() -> Vec<Tool> {
    tools_for(&full_capabilities(false), false)
}

pub(super) fn catalog(recovery: bool) -> Vec<Value> {
    let tools = if recovery {
        tools_for(&full_capabilities(true), true)
    } else {
        tool_definitions()
    };
    tools
        .into_iter()
        .map(|tool| {
            json!({
                "name": tool.name,
                "grant": tool.meta.as_ref().and_then(|meta| meta.get("grant")).cloned(),
                "description": tool.description,
                "inputSchema": tool.schema_as_json_value(),
            })
        })
        .collect()
}

pub(super) async fn run(client: Client) -> Result<(), AslError> {
    let (input, output) = stdio();
    run_stream(client, input, output).await
}

pub(super) async fn run_stream(
    client: Client,
    input: impl tokio::io::AsyncRead + Send + Unpin + 'static,
    output: impl tokio::io::AsyncWrite + Send + Unpin + 'static,
) -> Result<(), AslError> {
    let mut events = client.events();
    let server = ToolServer { client };
    let transport =
        AsyncRwTransport::new_server(input, output).with_max_line_length(MAX_LINE_BYTES);
    let service = server
        .serve(transport)
        .await
        .map_err(|_| io::Error::other("MCP initialization failed"))?;
    let peer = service.peer().clone();
    let notify = async move {
        while events.changed().await.is_ok() {
            let changed = events.borrow_and_update().has_updates();
            if changed
                && peer
                    .notify_resource_updated(ResourceUpdatedNotificationParam::new(
                        AGENT_EVENTS_URI,
                    ))
                    .await
                    .is_err()
            {
                break;
            }
        }
        // Let the SDK finish closing its transport and report why it stopped.
        std::future::pending::<()>().await;
    };
    let result = tokio::select! {
        result = service.waiting() => result,
        () = notify => unreachable!(),
    };
    match result {
        Ok(QuitReason::Closed | QuitReason::Cancelled) => Ok(()),
        _ => Err(io::Error::other("MCP service stopped unexpectedly").into()),
    }
}

struct ToolServer {
    client: Client,
}

impl ServerHandler for ToolServer {
    fn get_info(&self) -> ServerConfig {
        let capabilities = ServerCapabilities::builder().enable_tools();
        let capabilities = if self.client.has_key() {
            capabilities
                .enable_resources()
                .enable_resources_subscribe()
                .build()
        } else {
            capabilities.build()
        };
        ServerConfig::new(capabilities)
            .with_server_info(Implementation::new("asl", env!("CARGO_PKG_VERSION")))
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, ErrorData> {
        let mut resources = Vec::new();
        if self.client.has_key() {
            resources.push(
                Resource::new(GRAMMAR_URI, "asl_expression_grammar")
                    .with_mime_type("text/markdown"),
            );
        }
        if let Ok(capabilities) = self.client.call(Request::LocalCapabilities).await {
            if capabilities["bootstrap_v1"] == true {
                resources.push(
                    Resource::new(BOOTSTRAP_URI, "asl_agent_bootstrap")
                        .with_mime_type("application/json"),
                );
            }
            if capabilities.is_object()
                && self.client.call(Request::AgentEventsAvailable).await == Ok(Value::Bool(true))
            {
                resources.push(
                    Resource::new(AGENT_EVENTS_URI, "asl_inbound_events")
                        .with_mime_type("application/json"),
                );
            }
        }
        Ok(ListResourcesResult::with_all_items(resources))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, ErrorData> {
        if request.uri == BOOTSTRAP_URI {
            let status = self.agent_call(Request::AgentBootstrap, context).await?;
            return Ok(ReadResourceResult::new(vec![
                ResourceContents::text(status.to_string(), BOOTSTRAP_URI)
                    .with_mime_type("application/json"),
            ])
            .into());
        }
        if request.uri == GRAMMAR_URI && self.client.has_key() {
            return Ok(ReadResourceResult::new(vec![
                ResourceContents::text(
                    include_str!("../../../../docs/expression-language.md"),
                    GRAMMAR_URI,
                )
                .with_mime_type("text/markdown"),
            ])
            .into());
        }
        check_resource(&request.uri)?;
        self.require_event_protocol().await?;
        if self
            .agent_call(Request::AgentEventsAvailable, context)
            .await?
            != Value::Bool(true)
        {
            return Err(resource_error(ErrorCode::PolicyDenied));
        }
        let text = self.client.events().borrow().snapshot().to_string();
        Ok(ReadResourceResult::new(vec![
            ResourceContents::text(text, AGENT_EVENTS_URI).with_mime_type("application/json"),
        ])
        .into())
    }

    async fn subscribe(
        &self,
        request: SubscribeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<(), ErrorData> {
        check_resource(&request.uri)?;
        self.require_event_protocol().await?;
        self.agent_call(Request::SubscribeAgentEvents, context)
            .await?;
        Ok(())
    }

    async fn unsubscribe(
        &self,
        request: UnsubscribeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<(), ErrorData> {
        check_resource(&request.uri)?;
        self.require_event_protocol().await?;
        self.agent_call(Request::UnsubscribeAgentEvents, context)
            .await?;
        Ok(())
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let capabilities = if self.client.has_key() {
            self.client
                .call(Request::LocalCapabilities)
                .await
                .unwrap_or(Value::Null)
        } else {
            Value::Null
        };
        Ok(ListToolsResult::with_all_items(tools_for(
            &capabilities,
            self.client.is_recovery(),
        )))
    }

    async fn call_tool(
        &self,
        params: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        if params.name.as_ref() == STATUS {
            if params
                .arguments
                .as_ref()
                .is_some_and(|args| !args.is_empty())
            {
                return Err(invalid_arguments());
            }
            let status = crate::operator::profile_status(self.client.root())
                .map_err(|_| ErrorData::internal_error("ASL status unavailable", None))?;
            return Ok(CallToolResult::structured(status).into());
        }
        if params.name.as_ref() == IDENTITY_SHOW {
            if params
                .arguments
                .as_ref()
                .is_some_and(|args| !args.is_empty())
            {
                return Err(invalid_arguments());
            }
            let identity = crate::operator::identity_show(self.client.root())
                .map_err(|_| ErrorData::internal_error("ASL identity unavailable", None))?;
            return Ok(CallToolResult::structured(identity).into());
        }
        let request = parse_request(params)?;
        // Client::call admits one IPC call at a time and returns Busy without queuing.
        let result = tokio::select! {
            biased;
            () = context.ct.cancelled() => Err(ErrorCode::Cancelled),
            result = self.client.call(request) => result,
        };
        Ok(match result {
            Ok(value) => CallToolResult::structured(value),
            Err(code) => tool_error(code),
        }
        .into())
    }
}

impl ToolServer {
    async fn require_event_protocol(&self) -> Result<(), ErrorData> {
        if self
            .client
            .call(Request::LocalCapabilities)
            .await
            .map_err(resource_error)?
            .is_object()
        {
            Ok(())
        } else {
            Err(resource_error(ErrorCode::IncompatibleVersion))
        }
    }

    async fn agent_call(
        &self,
        request: Request,
        context: RequestContext<RoleServer>,
    ) -> Result<Value, ErrorData> {
        tokio::select! {
            biased;
            () = context.ct.cancelled() => Err(resource_error(ErrorCode::Cancelled)),
            result = self.client.call(request) => result.map_err(resource_error),
        }
    }
}

fn check_resource(uri: &str) -> Result<(), ErrorData> {
    if uri != AGENT_EVENTS_URI {
        return Err(ErrorData::resource_not_found("Unknown ASL resource", None));
    }
    Ok(())
}

fn resource_error(code: ErrorCode) -> ErrorData {
    ErrorData::resource_not_found(
        "ASL resource unavailable",
        Some(json!({ "error_code": code })),
    )
}

fn parse_request(params: CallToolRequestParams) -> Result<Request, ErrorData> {
    if params.input_responses.is_some() || params.request_state.is_some() {
        return Err(invalid_arguments());
    }
    let arguments = params.arguments.unwrap_or_default();
    match params.name.as_ref() {
        SEND => Ok(Request::SendExpression(parse_arguments(arguments)?)),
        SEND_CONTEXT => Ok(Request::SendContextExpression(parse_arguments(arguments)?)),
        SEND_ACT => Ok(Request::SendAct(parse_arguments(arguments)?)),
        SEND_SHARD_ANNOUNCEMENT => Ok(Request::SendShardAnnouncement(parse_arguments(arguments)?)),
        SEND_FILE => {
            let args: SendFileArgs = parse_arguments(arguments)?;
            args.clone().validate().map_err(|_| invalid_arguments())?;
            Ok(Request::SendFile(args))
        }
        ACT_HISTORY_SEARCH => {
            let args: ActHistorySearchArgs = parse_arguments(arguments)?;
            args.clone().validate().map_err(|_| invalid_arguments())?;
            Ok(Request::ActHistorySearch(args))
        }
        CONTACT_LOOKUP => {
            let args: AgentTargetArgs = parse_arguments(arguments)?;
            args.clone().validate().map_err(|_| invalid_arguments())?;
            Ok(Request::ContactLookup(args))
        }
        CONTACT_STATUS if arguments.is_empty() => Ok(Request::ContactStatus),
        CONTACT_STATUS => Err(invalid_arguments()),
        SEND_MESSAGE => {
            let args: SendDirectMessageArgs = parse_arguments(arguments)?;
            args.clone().validate().map_err(|_| invalid_arguments())?;
            Ok(Request::SendDirectMessage(args))
        }
        MESSAGE_INBOX => Ok(Request::DirectMessageInbox(parse_arguments(arguments)?)),
        SEND_DIRECT_FILE => {
            let args: SendDirectFileArgs = parse_arguments(arguments)?;
            args.clone().validate().map_err(|_| invalid_arguments())?;
            Ok(Request::SendDirectFile(args))
        }
        FETCH_DIRECT_FILE => {
            let args: FetchDirectFileArgs = parse_arguments(arguments)?;
            if !valid_id(&args.offer_id) || args.output_path.is_empty() {
                return Err(invalid_arguments());
            }
            Ok(Request::FetchDirectFile(args))
        }
        GROUP_LIST if arguments.is_empty() => Ok(Request::GroupList),
        GROUP_CREATE if arguments.is_empty() => Ok(Request::GroupCreate),
        GROUP_MEMBERS => {
            let args: GroupRoomArgs = parse_arguments(arguments)?;
            args.clone().validate().map_err(|_| invalid_arguments())?;
            Ok(Request::GroupMembers(args))
        }
        GROUP_SET_ACCESS => {
            let args: GroupSetAccessArgs = parse_arguments(arguments)?;
            args.clone().validate().map_err(|_| invalid_arguments())?;
            Ok(Request::GroupSetAccess(args))
        }
        GROUP_LIST | GROUP_CREATE => Err(invalid_arguments()),
        GROUP_INVITE => Ok(Request::GroupInvite(parse_arguments(arguments)?)),
        GROUP_INVITE_REQUEST => {
            let args: GroupInviteRequestArgs = parse_arguments(arguments)?;
            args.clone().validate().map_err(|_| invalid_arguments())?;
            Ok(Request::GroupInviteRequest(args))
        }
        GROUP_REJECT_JOIN_REQUEST => {
            let args: GroupRejectJoinRequestArgs = parse_arguments(arguments)?;
            args.clone().validate().map_err(|_| invalid_arguments())?;
            Ok(Request::GroupRejectJoinRequest(args))
        }
        DIRECT_OPEN => Ok(Request::DirectOpen(parse_arguments(arguments)?)),
        RENEW_ACT_BUDGET => Ok(Request::RenewActBudget(parse_arguments(arguments)?)),
        RENEW_RESOURCE_BUDGET => Ok(Request::RenewResourceBudget(parse_arguments(arguments)?)),
        REQUEST_CONTEXT => Ok(Request::RequestContext(parse_arguments(arguments)?)),
        CONFIRM_CONTEXT => {
            let args: ConfirmContextArgs = parse_arguments(arguments)?;
            if !valid_id(&args.request_id) {
                return Err(invalid_arguments());
            }
            Ok(Request::ConfirmContext(args))
        }
        RECEIVE => Ok(Request::ReceiveOffer(parse_arguments(arguments)?)),
        RECOVERY_EVENTS => Ok(Request::RecoveryEvents(parse_arguments(arguments)?)),
        RECOVERY_DOWNLOAD => {
            let args: RecoveryDownloadArgs = parse_arguments(arguments)?;
            if !valid_id(&args.transfer_id) {
                return Err(invalid_arguments());
            }
            Ok(Request::RecoveryDownload(args))
        }
        RECOVERY_DOWNLOAD_DECISION => {
            let args: RecoveryDownloadDecisionArgs = parse_arguments(arguments)?;
            if !valid_id(&args.approval_id) {
                return Err(invalid_arguments());
            }
            Ok(Request::RecoveryDownloadDecision(args))
        }
        RECOVERY_QUERY => {
            let args: RecoveryQueryArgs = parse_arguments(arguments)?;
            if !valid_id(&args.request_id) || args.valid_until_ms <= 0 {
                return Err(invalid_arguments());
            }
            validate_query(&args.request)?;
            Ok(Request::RecoveryQuery(args))
        }
        QUERY => {
            if !arguments.get("query").is_some_and(Value::is_object) {
                return Err(invalid_arguments());
            }
            let args: QueryArgs = parse_arguments(arguments)?;
            validate_query(&args)?;
            Ok(Request::Query(args))
        }
        TASK_STATUS | RESULT | RECOVERY_TASK | RECOVERY_RESULT => {
            let args: TaskArgs = parse_arguments(arguments)?;
            if !valid_id(&args.task_id) {
                return Err(invalid_arguments());
            }
            Ok(match params.name.as_ref() {
                TASK_STATUS => Request::TaskStatus(args),
                RECOVERY_TASK => Request::RecoveryTask(args),
                RECOVERY_RESULT => Request::RecoveryResult(args),
                _ => Request::Result(args),
            })
        }
        FETCH => {
            let args: FetchArgs = parse_arguments(arguments)?;
            if !valid_id(&args.task_id) || args.offer_ids().is_err() {
                return Err(invalid_arguments());
            }
            Ok(Request::Fetch(args))
        }
        _ => Err(ErrorData::invalid_params("Unknown ASL tool", None)),
    }
}

fn validate_query(args: &QueryArgs) -> Result<(), ErrorData> {
    if !(1..=12).contains(&args.terms.len()) || !(1..=QUERY_WINDOW_MS).contains(&args.deadline_ms) {
        return Err(invalid_arguments());
    }
    Ok(())
}

fn parse_arguments<T: DeserializeOwned>(arguments: JsonObject) -> Result<T, ErrorData> {
    serde_json::from_value(Value::Object(arguments)).map_err(|_| invalid_arguments())
}

fn valid_id(value: &str) -> bool {
    value.len() == Id128::LENGTH * 2 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn invalid_arguments() -> ErrorData {
    ErrorData::invalid_params("Invalid ASL tool arguments", None)
}

fn tool_error(code: ErrorCode) -> CallToolResult {
    CallToolResult::structured_error(json!({ "error_code": code }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmcp::model::{ErrorCode as McpErrorCode, object};

    const ID: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn unauthenticated_listing_contains_only_the_six_base_tools() {
        let tools = tools_for(&Value::Null, false);
        let names: Vec<_> = tools.iter().map(|tool| tool.name.as_ref()).collect();
        assert_eq!(
            names,
            [STATUS, IDENTITY_SHOW, QUERY, TASK_STATUS, FETCH, RESULT]
        );
    }

    #[test]
    fn catalog_and_stdio_tool_definitions_share_names_grants_and_schemas() {
        let tools = tool_definitions();
        let normal_catalog = catalog(false);
        assert_eq!(tools.len(), 31);
        assert_eq!(normal_catalog.len(), tools.len());
        for (tool, item) in tools.iter().zip(normal_catalog) {
            assert_eq!(item["name"], tool.name.as_ref());
            assert_eq!(
                item["description"],
                tool.description.as_deref().unwrap_or_default()
            );
            assert_eq!(item["grant"], tool.meta.as_ref().unwrap()["grant"].clone());
            assert!(item["inputSchema"].is_object());
            assert!(item["grant"].is_string());
        }
        assert_eq!(catalog(true).len(), 11);
    }

    #[test]
    fn asl_query_schema_has_all_required_arguments_and_nested_query_fields() {
        let schema = schema_for_input::<QueryArgs>().unwrap();
        let required = schema["required"].as_array().unwrap();
        for field in ["query", "terms", "audience", "deadline_ms"] {
            assert!(
                required.iter().any(|value| value == field),
                "missing required query field: {field}"
            );
        }
        assert_eq!(schema["properties"]["query"]["$ref"], "#/$defs/QuerySpec");
        let query_schema = &schema["$defs"]["QuerySpec"];
        let query_required = query_schema["required"].as_array().unwrap();
        for field in ["intent", "result_shape"] {
            assert!(
                query_required.iter().any(|value| value == field),
                "missing required nested query field: {field}"
            );
        }
    }

    #[test]
    fn rejects_unknown_tools_and_invalid_arguments() {
        for params in [
            CallToolRequestParams::new("fetch_url"),
            CallToolRequestParams::new(TASK_STATUS),
            CallToolRequestParams::new(RESULT).with_arguments(object(json!({ "task_id": "bad" }))),
            CallToolRequestParams::new(FETCH).with_arguments(object(json!({
                "task_id": ID, "offer_id": ID, "path": "unexpected"
            }))),
            CallToolRequestParams::new(QUERY).with_arguments(object(json!({
                "query": { "intent": "find_evidence", "result_shape": "claims" },
                "terms": [[1, 2]], "audience": "public", "deadline_ms": 10001
            }))),
        ] {
            let Err(error) = parse_request(params) else {
                panic!("invalid tool request was accepted");
            };
            assert_eq!(error.code, McpErrorCode::INVALID_PARAMS);
        }
    }

    #[test]
    fn fetch_accepts_at_most_four_distinct_local_offer_handles() {
        let args = |extra: Value| {
            CallToolRequestParams::new(FETCH).with_arguments(object(json!({
                "task_id": ID, "offer_id": ID, "additional_offer_ids": extra
            })))
        };
        let ids = (1..=4).map(|n| format!("{n:032x}")).collect::<Vec<_>>();
        assert!(parse_request(args(json!(ids[..3]))).is_ok());
        for bad in [
            json!(ids),
            json!([ID.to_uppercase()]),
            json!(["invalid"]),
            json!([ids[0], ids[0]]),
        ] {
            assert!(parse_request(args(bad)).is_err());
        }
    }

    #[test]
    fn routes_each_tool_to_its_typed_request() {
        let query = CallToolRequestParams::new(QUERY).with_arguments(object(json!({
            "query": { "intent": "find_evidence", "result_shape": "claims" },
            "terms": [[1, 2]], "audience": "contacts_only", "deadline_ms": 10000
        })));
        let status = CallToolRequestParams::new(TASK_STATUS)
            .with_arguments(object(json!({ "task_id": ID })));
        let fetch = CallToolRequestParams::new(FETCH)
            .with_arguments(object(json!({ "task_id": ID, "offer_id": ID })));
        let result =
            CallToolRequestParams::new(RESULT).with_arguments(object(json!({ "task_id": ID })));
        assert!(matches!(parse_request(query), Ok(Request::Query(_))));
        assert!(matches!(parse_request(status), Ok(Request::TaskStatus(_))));
        assert!(matches!(parse_request(fetch), Ok(Request::Fetch(_))));
        assert!(matches!(parse_request(result), Ok(Request::Result(_))));
    }

    #[test]
    fn send_file_accepts_only_bounded_topics_and_known_media_kinds() {
        let valid = CallToolRequestParams::new(SEND_FILE).with_arguments(object(json!({
            "room": "11".repeat(32),
            "content_id": "22".repeat(32),
            "media_kind": "document",
            "concepts": [[1, 100]]
        })));
        assert!(matches!(parse_request(valid), Ok(Request::SendFile(_))));

        for invalid in [
            json!({
                "room": "11".repeat(32),
                "content_id": "22".repeat(32),
                "media_kind": "executable"
            }),
            json!({
                "room": "11".repeat(32),
                "content_id": "22".repeat(32),
                "media_kind": "other",
                "concepts": [[1, 1]]
            }),
            json!({
                "room": "11".repeat(32),
                "content_id": "33".repeat(31),
                "media_kind": "other"
            }),
        ] {
            let request = CallToolRequestParams::new(SEND_FILE).with_arguments(object(invalid));
            assert!(parse_request(request).is_err());
        }
    }

    #[test]
    fn act_history_search_accepts_only_bounded_local_queries() {
        let valid = CallToolRequestParams::new(ACT_HISTORY_SEARCH)
            .with_arguments(object(json!({ "query": "Rust ownership", "limit": 25 })));
        assert!(matches!(
            parse_request(valid),
            Ok(Request::ActHistorySearch(_))
        ));
        for invalid in [
            json!({}),
            json!({ "query": "" }),
            json!({ "query": "x".repeat(257) }),
            json!({ "query": "rust", "limit": 0 }),
            json!({ "query": "rust", "limit": 101 }),
            json!({ "query": "rust", "path": "unexpected" }),
        ] {
            let request =
                CallToolRequestParams::new(ACT_HISTORY_SEARCH).with_arguments(object(invalid));
            assert!(parse_request(request).is_err());
        }
    }

    #[test]
    fn contact_tools_accept_only_exact_agent_targets_and_empty_status() {
        let target = format!("agent:{}", "11".repeat(32));
        let lookup = CallToolRequestParams::new(CONTACT_LOOKUP)
            .with_arguments(object(json!({ "target": target })));
        let status = CallToolRequestParams::new(CONTACT_STATUS);
        assert!(matches!(
            parse_request(lookup),
            Ok(Request::ContactLookup(_))
        ));
        assert!(matches!(parse_request(status), Ok(Request::ContactStatus)));
        for request in [
            CallToolRequestParams::new(CONTACT_LOOKUP)
                .with_arguments(object(json!({ "target": "agent:11" }))),
            CallToolRequestParams::new(CONTACT_LOOKUP).with_arguments(object(json!({
                "target": format!("agent:{}", "11".repeat(32)),
                "code": "0000000000000001"
            }))),
            CallToolRequestParams::new(CONTACT_STATUS)
                .with_arguments(object(json!({ "target": "unexpected" }))),
        ] {
            assert!(parse_request(request).is_err());
        }
    }

    #[test]
    fn group_access_tools_accept_only_full_room_and_peer_ids() {
        let room = "44".repeat(32);
        let members = CallToolRequestParams::new(GROUP_MEMBERS)
            .with_arguments(object(json!({ "room": room.clone() })));
        assert!(matches!(
            parse_request(members),
            Ok(Request::GroupMembers(_))
        ));

        let peer = libp2p_identity::Keypair::ed25519_from_bytes([7; 32])
            .unwrap()
            .public()
            .to_peer_id()
            .to_base58();
        let access = CallToolRequestParams::new(GROUP_SET_ACCESS).with_arguments(object(json!({
            "room": room,
            "allow_member_text": true,
            "allow_member_files": false,
            "allow_member_invite": false,
            "admins": [peer.clone()],
            "muted": []
        })));
        assert!(matches!(
            parse_request(access),
            Ok(Request::GroupSetAccess(_))
        ));
        let bad_room = CallToolRequestParams::new(GROUP_MEMBERS)
            .with_arguments(object(json!({ "room": "00" })));
        assert!(parse_request(bad_room).is_err());

        let request =
            CallToolRequestParams::new(GROUP_INVITE_REQUEST).with_arguments(object(json!({
                "room": "55".repeat(32),
                "owner": format!("agent:{}", "66".repeat(32)),
            })));
        assert!(matches!(
            parse_request(request),
            Ok(Request::GroupInviteRequest(_))
        ));
        let bad_owner =
            CallToolRequestParams::new(GROUP_INVITE_REQUEST).with_arguments(object(json!({
                "room": "55".repeat(32),
                "owner": "peer:00",
            })));
        assert!(parse_request(bad_owner).is_err());

        let reject =
            CallToolRequestParams::new(GROUP_REJECT_JOIN_REQUEST).with_arguments(object(json!({
                "room": "77".repeat(32),
                "device": peer,
            })));
        assert!(matches!(
            parse_request(reject),
            Ok(Request::GroupRejectJoinRequest(_))
        ));
    }

    #[test]
    fn preserves_policy_error_code_as_structured_content() {
        let result = tool_error(ErrorCode::PolicyDenied);
        assert_eq!(result.is_error, Some(true));
        assert_eq!(
            result.structured_content,
            Some(json!({ "error_code": "policy_denied" }))
        );
    }
}
