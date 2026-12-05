use super::*;
use crate::{
    direct_inbound,
    downloads::download_channel,
    libraries::LocalLibraries,
    mcp::{HostGrant, McpWorker, test_host::Host},
    outgoing_query_channel,
    paths::AppPaths,
    supervisor::DownloadDriverEvent,
};
use alloy_primitives::hex;
use asl_store::{
    dashboard::Dashboard,
    group_access::GroupFileAccessKind,
    resources::SnapshotBroker,
    transfers::{DownloadMode, UploadMode},
};
use asl_types::manifest::{CHUNK_SIZE, Manifest, content_id, encode_manifest};

pub(super) fn run(
    core: Supervisor,
    tick: impl Fn(&mut Supervisor) -> Result<(), AslError>,
) -> Result<(), AslError> {
    let (port, queries) = outgoing_query_channel();
    let (downloads, runtime) = download_channel();
    let mut bridge = crate::downloads::DownloadBridge::spawn(core.home.clone(), runtime)?;
    let _worker = McpWorker::spawn_with_mail(
        core.home.clone(),
        HostGrant::from_environment()?.unwrap(),
        port,
        downloads,
        core.mailbox.port.clone(),
        None,
    )?;
    core.run_with_transfer_handler(queries, |core, transfer, event| {
        match event {
            DownloadDriverEvent::Network(event) => bridge.forward(event),
            DownloadDriverEvent::Tick => {
                tick(core)?;
                bridge.poll(unix_time_ms()?, |request| {
                    core.send_download_request(transfer, request)
                });
            }
        }
        Ok(())
    })
}

pub(super) fn verify(registry: &Path, nodes: &[(PeerId, PathBuf, RegistryClaim); 3]) {
    let [
        (a_peer, a_home, (a_id, _)),
        (b_peer, b_home, (b_id, _)),
        (_, _, (offline, _)),
    ] = nodes;
    let a_db = a_home.join("state/asl.sqlite3");
    let b_db = b_home.join("state/asl.sqlite3");
    let [a_key, b_key] = rand::random::<[[u8; 32]; 2]>();
    let (mut a, ready_a) = CoreProcess::start_with_grant(a_home, registry, false, Some(a_key));
    let (mut b, ready_b) = CoreProcess::start_with_grant(b_home, registry, false, Some(b_key));
    b.dial(&ready_a, a_peer);
    b.connection(&ready_a["peer"]);
    a.connection(&ready_b["peer"]);
    direct_inbound::configure(&a_db, "answer").unwrap();
    direct_inbound::configure(&b_db, "browse").unwrap();
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        tokio::time::timeout(WAIT * 2, async {
            let mut alice = Host::connect_to_core(a_home.clone(), a_key).await;
            let mut bob = Host::connect_to_core(b_home.clone(), b_key).await;
            let address = |agent: AgentId| format!("agent:{}", hex::encode(agent.0));
            let concept = json!(["concept", hex::encode(b_id.0), 9, 1, 903]);
            let question = json!(["meaning", concept]);
            for peer in [*b_id, *offline] {
                let result = alice.call("asl_send_expression", json!({"target":address(peer), "expression":question})).await;
                assert_eq!(result["error_code"], "policy_denied", "{result}");
            }
            for (db, contact, peer) in [(&a_db, *b_id, b_peer), (&b_db, *a_id, a_peer)] {
                let mut store = asl_store::open_store(db).unwrap();
                let code = asl_types::record::short_code(contact);
                let at = unix_time_ms().unwrap();
                assert!(store.record_contact_binding_candidate(contact, peer, code, at).unwrap());
                store.approve_contact_binding(contact, peer, code, at).unwrap();
                assert!(store.authorized_contacts().unwrap().is_empty());
                store.grant_contact_access(contact, peer, at as i64).unwrap();
            }
            let queued = alice.call("asl_send_expression", json!({"target":address(*b_id),"expression":question})).await;
            let id = &queued["message_id"];
            assert!(id.is_string(), "{queued}");
            let incoming = bob.notified("expression", "message_id", id).await;
            assert_eq!(incoming["expression"], question);
            assert_eq!(incoming["agent"], address(*a_id));
            assert_eq!(&incoming["root_task_id"], id);
            let definition = json!(["meaning_is",concept,1,["op","gt",["var",0],["int","8"]]]);
            let reply = json!({"target":incoming["agent"],"root":incoming["root_task_id"],"expression":definition});
            let denied = bob.call("asl_send_expression", reply.clone()).await;
            assert_eq!(denied["error_code"], "policy_denied", "{denied}");
            direct_inbound::configure(&b_db, "answer").unwrap();
            let sent = bob.call("asl_send_expression", reply).await;
            assert!(sent["message_id"].is_string(), "{sent}");
            assert_ne!(&sent["message_id"], id);
            let answer = alice.notified("expression", "message_id", &sent["message_id"]).await;
            assert_eq!(&answer["root_task_id"], id);
            assert_eq!(answer["agent"], address(*b_id));
            assert_eq!(answer["expression"], definition);

            verify_inbox_request(&mut alice, b_home, a_home, &a_db).await;

            let created = alice.call("asl_group_create", json!({})).await;
            assert!(created["room"].is_string(), "{created}");
            let room_text = created["room"].as_str().unwrap().to_owned();
            let room = Hash32(hex::decode_to_array(&room_text).unwrap());
            let connection = a.connection(&ready_b["peer"]);
            a.invite(room, connection, &mut b, 1);

            let act_sent = alice
                .call(
                    "asl_send_act",
                    json!({
                        "room": room_text,
                        "act_type": "inform",
                        "nl_body": "local MCP Agent A to Agent B",
                        "attachments": []
                    }),
                )
                .await;
            assert!(act_sent["message_id"].is_string(), "{act_sent}");
            let act_received = bob
                .notified("act", "message_id", &act_sent["message_id"])
                .await;
            assert_eq!(
                act_received["agent"],
                format!("agent:{}", hex::encode(a_id.0))
            );
            assert_eq!(
                act_received["room"],
                format!("group:{}", hex::encode(room.0))
            );
            assert_eq!(
                act_received["untrusted_remote_data"]["text"],
                "local MCP Agent A to Agent B"
            );

            let reply_sent = bob
                .call(
                    "asl_send_act",
                    json!({
                        "room": room_text,
                        "act_type": "inform",
                        "nl_body": "local MCP Agent B to Agent A",
                        "attachments": []
                    }),
                )
                .await;
            assert!(reply_sent["message_id"].is_string(), "{reply_sent}");
            let reply_received = alice
                .notified("act", "message_id", &reply_sent["message_id"])
                .await;
            assert_eq!(
                reply_received["agent"],
                format!("agent:{}", hex::encode(b_id.0))
            );
            assert_eq!(
                reply_received["untrusted_remote_data"]["text"],
                "local MCP Agent B to Agent A"
            );

            let file_bytes = b"ASL local group attachment\nsecond line\n";
            let library = a_home.with_extension("mcp-library");
            fs::create_dir(&library).unwrap();
            fs::write(library.join("agent-note.md"), file_bytes).unwrap();
            let mut sender_store = asl_store::open_store(&a_db).unwrap();
            let local_group = sender_store.mls_room_snapshot(room).unwrap().unwrap().local_id;
            sender_store.set_upload_mode(UploadMode::Ask).unwrap();
            let paths = AppPaths::open_existing(a_home).unwrap();
            let mut libraries = LocalLibraries::open(&paths).unwrap();
            let grant = libraries
                .authorize_directory(
                    &library,
                    &["md".into()],
                    &asl_policy::Audience::Group(local_group.clone()),
                    file_bytes.len() as u64,
                )
                .unwrap();
            libraries
                .import_source(&grant, Path::new("agent-note.md"))
                .unwrap();
            let manifest = Manifest {
                file_size: file_bytes.len() as u64,
                file_hash: *blake3::hash(file_bytes).as_bytes(),
                chunk_hashes: file_bytes
                    .chunks(CHUNK_SIZE as usize)
                    .map(|chunk| *blake3::hash(chunk).as_bytes())
                    .collect(),
            };
            let file_content = Hash32(content_id(&encode_manifest(&manifest).unwrap()));
            let mut receiver_store = asl_store::open_store(&b_db).unwrap();
            receiver_store
                .set_download_mode(DownloadMode::Ask)
                .unwrap();
            assert!(
                sender_store
                    .group_can_access_file(
                        &local_group,
                        b_peer,
                        &file_content,
                        GroupFileAccessKind::Fetch
                    )
                    .unwrap(),
                "group owner policy must allow this member to fetch the offered file"
            );
            let receiver_group = receiver_store
                .mls_room_snapshot(room)
                .unwrap()
                .unwrap()
                .local_id;
            assert!(
                receiver_store
                    .group_can_access_file(
                        &receiver_group,
                        a_peer,
                        &file_content,
                        GroupFileAccessKind::Read
                    )
                    .unwrap(),
                "receiver group policy must allow the source member to serve the file"
            );
            let offered = alice
                .call(
                    "asl_send_file",
                    json!({
                        "room": room_text,
                        "content_id": hex::encode(file_content.0),
                        "media_kind": "document",
                        "concepts": []
                    }),
                )
                .await;
            assert_eq!(offered["content_id"], hex::encode(file_content.0), "{offered}");
            let offer_notice = bob
                .notified("file_offer", "message_id", &offered["offer_id"])
                .await;
            let received_offer_id = offer_notice["offer_id"].clone();

            let inbox = b_home.with_extension("mcp-inbox");
            fs::create_dir(&inbox).unwrap();
            let inbox_grant = SnapshotBroker::open(b_home)
                .unwrap()
                .authorize_inbox_directory(&inbox, file_bytes.len() as u64)
                .unwrap();
            let permission = bob
                .call("asl_receive_offer", json!({"offer_id":received_offer_id}))
                .await;
            assert_eq!(permission["status"], "inbox_permission_required", "{permission}");
            let request = Dashboard::load(&b_db)
                .unwrap()
                .host_inbox_request
                .expect("MCP file receive must request a local inbox authorization");
            receiver_store
                .decide_host_inbox(request, Some(inbox_grant), unix_time_ms().unwrap())
                .unwrap();
            bob.notified("inbox_permission", "status", &json!("granted"))
                .await;
            let queued = bob
                .call("asl_receive_offer", json!({"offer_id":received_offer_id}))
                .await;
            assert_eq!(queued["status"], "queued", "{queued}");

            wait_for("sender upload consent", || {
                !sender_store.upload_consents().unwrap().is_empty()
            });
            let [upload] = sender_store.upload_consents().unwrap().try_into().unwrap();
            assert_eq!(upload.content_id, file_content);
            sender_store.decide_upload(upload.approval_id, true).unwrap();

            let deadline = Instant::now() + Duration::from_secs(10);
            let received = loop {
                let status = bob
                    .call("asl_receive_offer", json!({"offer_id":received_offer_id}))
                    .await;
                if status["status"] == "awaiting_approval" {
                    break status;
                }
                assert!(
                    status["status"] == "queued" || status["error_code"] == "timeout",
                    "file receive failed before approval: {status}"
                );
                assert!(Instant::now() < deadline, "file offer did not reach approval");
                thread::sleep(Duration::from_millis(50));
            };
            let transfer = received["transfer_id"].as_str().unwrap().to_owned();
            bob.wait_transfer_notice("file_approval_required", &transfer)
                .await;
            wait_for("receiver download consent", || {
                !receiver_store.download_consents().unwrap().is_empty()
            });
            let [download] = receiver_store
                .download_consents()
                .unwrap()
                .try_into()
                .unwrap();
            assert_eq!(download.content_id, file_content);
            receiver_store
                .decide_download(download.approval_id, true)
                .unwrap();
            bob.wait_transfer_notice("file_received", &transfer).await;
            let mut received_files = fs::read_dir(&inbox)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect::<Vec<_>>();
            assert_eq!(received_files.len(), 1);
            let received_bytes = fs::read(received_files.pop().unwrap()).unwrap();
            assert_eq!(received_bytes, file_bytes);
            assert_eq!(
                blake3::hash(&received_bytes),
                blake3::hash(file_bytes)
            );

            bob.close().await;
            alice.close().await;
        }).await.expect("host-to-host expression exchange timed out");
    });
    b.close();
    a.close();
}

fn wait_for(stage: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready() {
        assert!(Instant::now() < deadline, "timed out waiting for {stage}");
        thread::sleep(Duration::from_millis(50));
    }
}

async fn verify_inbox_request(
    host: &mut Host,
    provider: &Path,
    receiver: &Path,
    receiver_db: &Path,
) {
    use asl_store::{dashboard::Dashboard, resources::SnapshotBroker};
    let library = provider.with_extension("library");
    fs::create_dir(&library).unwrap();
    fs::write(library.join("sample.rs"), b"const N: u8 = 8;\n").unwrap();
    let mut broker = SnapshotBroker::open(provider).unwrap();
    let grant = broker
        .authorize_directory(&library, &["rs".into()], &asl_policy::Audience::Public, 256)
        .unwrap();
    broker
        .import_source(&grant, Path::new("sample.rs"))
        .unwrap();
    let rust = ConceptRef::RUST;
    let task = host.call("asl_query", json!({
        "query":{"intent":"locate_resource","result_shape":"resources"},
        "terms":[[rust.vocabulary_id, rust.concept_id]], "audience":"contacts_only", "deadline_ms":10000
    })).await;
    assert!(task["task_id"].is_string(), "{task}");
    let offer = host
        .notified("task_file_offer", "task_id", &task["task_id"])
        .await;
    assert_eq!(offer["inbox_permission_required"], true);
    assert!(
        Dashboard::load(receiver_db)
            .unwrap()
            .host_inbox_request
            .is_none()
    );
    let selection = json!({"task_id":task["task_id"],"offer_id":offer["offer_id"]});
    let result = host.call("asl_fetch", selection.clone()).await;
    assert_eq!(result, json!({"status":"inbox_permission_required"}));
    let view = Dashboard::load(receiver_db).unwrap();
    let request = view.host_inbox_request.unwrap();
    assert!(view.access.is_empty() && view.download_approvals.is_empty());
    let state = host
        .call("asl_task_status", json!({"task_id": task["task_id"]}))
        .await;
    assert_eq!(state["downloads"], json!([]), "{state}");

    let directory = receiver.with_extension("inbox");
    fs::create_dir(&directory).unwrap();
    let grant = SnapshotBroker::open(receiver)
        .unwrap()
        .authorize_inbox_directory(&directory, 4096)
        .unwrap();
    let mut store = asl_store::open_store(receiver_db).unwrap();
    store
        .set_download_mode(asl_store::transfers::DownloadMode::Ask)
        .unwrap();
    store
        .decide_host_inbox(request, Some(grant), unix_time_ms().unwrap())
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(5),
        host.notified("inbox_permission", "status", &json!("granted")),
    )
    .await
    .expect("Core did not push the local directory decision");
    let deadline = Instant::now() + Duration::from_secs(7);
    let pending = loop {
        let result = host.call("asl_fetch", selection.clone()).await;
        if result["status"] == "awaiting_approval" {
            break result;
        }
        assert_eq!(result["error_code"], "timeout", "{result}");
        if Instant::now() >= deadline {
            let state = host
                .call("asl_task_status", json!({"task_id":task["task_id"]}))
                .await;
            let peer = Dashboard::load(&provider.join("state/asl.sqlite3")).unwrap();
            panic!(
                "after directory binding: {state}, sender upload mode {}, pending uploads {}",
                peer.upload_mode,
                peer.upload_approvals.len()
            );
        }
    };
    let transfer = pending["transfer_id"].as_str().unwrap();
    host.wait_transfer_notice("file_approval_required", transfer)
        .await;
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);
    let choices = store.download_consents().unwrap();
    assert_eq!(choices.len(), 1);
    store.decide_download(choices[0].approval_id, true).unwrap();
    host.wait_transfer_notice("file_received", transfer).await;
    assert_eq!(
        fs::read(choices[0].destination_path.clone()).unwrap(),
        b"const N: u8 = 8;\n"
    );
}
