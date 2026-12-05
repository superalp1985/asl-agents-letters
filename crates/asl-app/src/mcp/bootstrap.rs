use asl_agent::QueryScope;
use asl_types::protocol::{ASL_PROTOCOL_MAJOR, ASL_PROTOCOL_MINOR};
use serde_json::{Value, json};

use crate::network_identity::NetworkAdmissionStatus;

pub(super) fn report(
    admission: NetworkAdmissionStatus,
    scope: QueryScope,
    push: bool,
    recovery: bool,
    capabilities: &Value,
) -> Value {
    let (readiness, next_step) = match admission {
        NetworkAdmissionStatus::TrustConfigurationMissing => (
            "network_profile_missing",
            "configure_trusted_network_profile",
        ),
        NetworkAdmissionStatus::DeviceDirectoryMissing => {
            ("device_directory_missing", "complete_device_registration")
        }
        NetworkAdmissionStatus::DeviceDirectoryUnavailable => (
            "device_directory_unavailable",
            "restore_signed_device_directory",
        ),
        NetworkAdmissionStatus::ChainUnavailable => {
            ("network_unavailable", "retry_when_network_is_available")
        }
        NetworkAdmissionStatus::RegistryAnchorMissing => {
            ("registration_required", "complete_identity_registration")
        }
        NetworkAdmissionStatus::Active => ("network_ready", "none"),
    };
    let next_actions = match admission {
        NetworkAdmissionStatus::TrustConfigurationMissing => {
            vec!["configure_trusted_network_profile"]
        }
        NetworkAdmissionStatus::DeviceDirectoryMissing => {
            vec!["prepare_device_directory", "submit_identity_registration"]
        }
        NetworkAdmissionStatus::DeviceDirectoryUnavailable => {
            vec!["restore_signed_device_directory"]
        }
        NetworkAdmissionStatus::ChainUnavailable => vec!["retry_network_admission"],
        NetworkAdmissionStatus::RegistryAnchorMissing => vec!["submit_identity_registration"],
        NetworkAdmissionStatus::Active => Vec::new(),
    };
    let mut available = vec!["query"];
    if !recovery {
        available.push("fetch");
    }
    if push {
        available.push("inbound_events");
    }
    for name in [
        "send_expression",
        "send_context_expression",
        "request_context",
        "act_history",
        "contacts_manage",
        "receive_offer",
        "task_recovery",
        "recovery_query",
        "recovery_results",
        "recovery_download",
        "recovery_download_decision",
    ] {
        if capabilities[name] == true {
            available.push(name);
        }
    }
    json!({
        "schema": "asl-agent-bootstrap-v1",
        "schema_version": 1,
        "protocol_version": { "major": ASL_PROTOCOL_MAJOR, "minor": ASL_PROTOCOL_MINOR },
        "local_identity": "ready",
        "network_readiness": readiness,
        "next_step": next_step,
        "next_actions": next_actions,
        "query_scope": match scope {
            QueryScope::ContactsOnly => "contacts_only",
            QueryScope::Public => "public",
        },
        "relay_strategy": {
            "order": crate::relay_candidates::RELAY_SELECTION_ORDER,
            "rule": crate::relay_candidates::RELAY_SELECTION_RULE,
            "invite_rule": "Every invitation must carry relay hints already verified by the inviter. The invitee reserves those hints before attempting peer discovery.",
            "reconnect_rule": "An invitation is only for first contact. After binding, reconnect the saved AgentId and PeerId through cached addresses, mDNS, DHT, and relays when network addresses change. Do not request a new invitation unless identity was reset or the contact binding was explicitly removed.",
            "route_rebuild_rule": "An address or NAT change invalidates routes, not the contact. Rebuild router mappings, publish fresh listeners, refresh the same ordered first-16 recommended relay reservations, and rerun AutoNAT/DCUtR automatically. The stable relay order gives both Agents an overlapping rendezvous set. Hole punching is repeated when needed; no new invitation is required.",
            "agent_action": "Do not ask the user for relay addresses or peer IDs during normal operation. If direct, remembered, and recommended relays all fail, report the exact route failure and wait for both users to authorize a replacement. Only then search for or verify a new Circuit Relay v2 endpoint and add it to the local candidate pool.",
            "add_command_template": "asl-core --network relay add <verified-multiaddr>"
        },
        "available_capabilities": available,
    })
}
