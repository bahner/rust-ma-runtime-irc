use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use ciborium::Value as CborValue;
use ma_core::config::SecretBundle;
use ma_core::{
    decode_content, new_ma_endpoint, Did, DidDocumentResolver, Inbox, MaEndpoint, Message,
    SigningKey, CONTENT_TYPE_TERM, INBOX_PROTOCOL_ID, IPFS_PROTOCOL_ID, MESSAGE_TYPE_MESSAGE,
};
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{debug, info, warn};

use crate::bridge::{spawn_room_bridge, BridgeMessage};
use crate::channel::{IrcBinding, PresenceRecord};
use crate::protocol::*;
use crate::root::{RecycledEntity, RoomSnapshot, RootActor, TraverseReply};

#[derive(Clone)]
pub struct RpcRuntime {
    pub endpoint: Arc<tokio::sync::RwLock<Option<Box<dyn MaEndpoint>>>>,
    pub endpoint_id: String,
    pub rpc_inbox: Inbox<Message>,
    pub ipfs_inbox: Inbox<Message>,
    pub resolver: Arc<dyn DidDocumentResolver>,
    pub signing_key: SigningKey,
    pub runtime_did: String,
    pub irc_bridges: Arc<tokio::sync::Mutex<HashMap<String, mpsc::Sender<BridgeMessage>>>>,
    pub pending_replies: Arc<tokio::sync::Mutex<HashMap<String, oneshot::Sender<Message>>>>,
}

impl RpcRuntime {
    pub fn services(&self) -> Vec<String> {
        let endpoint_id = &self.endpoint_id;
        vec![
            format!("/iroh/{endpoint_id}{INBOX_PROTOCOL_ID}"),
            format!("/iroh/{endpoint_id}{IPFS_PROTOCOL_ID}"),
        ]
    }

    async fn send_message_to(&self, to_actor: &str, message: &Message) -> Result<()> {
        let guard = self.endpoint.read().await;
        let endpoint = guard
            .as_ref()
            .ok_or_else(|| anyhow!("transport endpoint is closed"))?;
        let mut outbox = endpoint
            .outbox(self.resolver.as_ref(), to_actor, INBOX_PROTOCOL_ID)
            .await?;
        outbox.send(message).await?;
        Ok(())
    }

    /// Gracefully close all IRC bridges, waiting for their IRC sessions to quit.
    pub async fn stop_all_irc_bridges(&self) {
        let senders: Vec<mpsc::Sender<BridgeMessage>> = {
            let mut registry = self.irc_bridges.lock().await;
            registry.drain().map(|(_, sender)| sender).collect()
        };
        for sender in &senders {
            let _ = sender.send(BridgeMessage::Stop).await;
        }
        for sender in senders {
            let _ = sender.closed().await;
        }
    }

    /// Gracefully close the transport endpoint, sending connection close
    /// notifications to peers instead of dropping the iroh endpoint.
    pub async fn close_endpoint(&self) {
        let mut guard = self.endpoint.write().await;
        if let Some(mut endpoint) = guard.take() {
            endpoint.close().await;
        }
    }
}

pub async fn init_rpc_runtime(
    runtime_did: &str,
    bundle: &SecretBundle,
    resolver: Arc<dyn DidDocumentResolver>,
) -> Result<RpcRuntime> {
    Did::validate(runtime_did).context("invalid runtime did")?;
    let signing_key = bundle.signing_key().context("building signing key")?;
    let encryption_key = bundle.encryption_key().context("building encryption key")?;

    let mut endpoint = new_ma_endpoint(
        bundle.iroh_secret_key,
        encryption_key,
        resolver.clone(),
        false,
    )
    .await
    .context("starting iroh endpoint")?;
    let endpoint_id = endpoint.id();
    let rpc_inbox = endpoint.service(INBOX_PROTOCOL_ID);
    let ipfs_inbox = endpoint.service(IPFS_PROTOCOL_ID);
    let endpoint = Arc::new(tokio::sync::RwLock::new(Some(endpoint)));

    Ok(RpcRuntime {
        endpoint,
        endpoint_id,
        rpc_inbox,
        ipfs_inbox,
        resolver,
        signing_key,
        runtime_did: runtime_did.to_string(),
        irc_bridges: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        pending_replies: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
    })
}

pub async fn run_rpc_loop(
    runtime: RpcRuntime,
    root: Arc<tokio::sync::Mutex<RootActor>>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    info!(did = %runtime.runtime_did, "rpc loop started");
    loop {
        if *shutdown.borrow() {
            break;
        }
        let now = now_secs();
        // Keep the IPFS service drained so it stays healthy even before a full handler exists.
        runtime.ipfs_inbox.drain(now);
        for message in runtime.rpc_inbox.drain(now) {
            if message.message_type != MESSAGE_TYPE_MESSAGE {
                debug!(
                    message_type = %message.message_type,
                    from = %message.from,
                    id = %message.id,
                    "ignoring non-message traffic in inbox"
                );
                continue;
            }
            let Some(message) = route_incoming(&runtime.pending_replies, message).await else {
                continue;
            };
            debug!(from = %message.from, to = %message.to, id = %message.id, "dispatching actor message");
            if let Err(error) = handle_rpc_message(&runtime, &root, &message).await {
                warn!(error = %error, from = %message.from, id = %message.id, "rpc handler error");
            }
        }
        tokio::select! {
            result = shutdown.changed() => {
                if result.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
        }
    }
    info!(did = %runtime.runtime_did, "rpc loop stopped");
    Ok(())
}

/// Deliver a reply to its waiting requester, or return a message that should
/// be dispatched as a new command.
///
/// Fire-and-forget requests (`send_term`) have no waiter. Their replies must
/// be dropped: dispatching one as a command makes the recipient answer with an
/// error, which becomes the next reply, and so on forever.
async fn route_incoming(
    pending_replies: &tokio::sync::Mutex<HashMap<String, oneshot::Sender<Message>>>,
    message: Message,
) -> Option<Message> {
    let Some(reply_to) = message.reply_to.clone() else {
        return Some(message);
    };
    match pending_replies.lock().await.remove(&reply_to) {
        Some(waiter) => {
            let _ = waiter.send(message);
        }
        None => {
            debug!(
                reply_to = %reply_to,
                from = %message.from,
                "ignoring unawaited reply"
            );
        }
    }
    None
}

async fn handle_rpc_message(
    runtime: &RpcRuntime,
    root: &Arc<tokio::sync::Mutex<RootActor>>,
    message: &Message,
) -> Result<()> {
    if !is_full_did_url(&message.to) && !is_bare_did(&message.to) {
        warn!(
            from = %message.from,
            to = %message.to,
            "rejecting message with non-DID recipient"
        );
        return Ok(());
    }
    let to = Did::try_from(message.to.as_str()).context("invalid RPC target did")?;

    let (_, payload) = decode_content(&message.content).context("decoding RPC multicodec")?;
    let term_value: CborValue =
        ciborium::de::from_reader(&mut &payload[..]).context("decoding RPC term")?;
    let (verb, args, raw_args) = parse_term(&term_value)?;

    // Always answer ping. If addressed to a fragment, reply from that fragment;
    // if addressed to bare runtime DID, reply from bare runtime DID.
    if verb == ":ping" {
        debug!(from = %message.from, target = %message.to, "handling ping");
        let mut pong = Vec::new();
        ciborium::ser::into_writer(&CborValue::Text(":pong".to_string()), &mut pong)
            .context("encoding :pong")?;
        let from_actor = match to.fragment.as_deref() {
            Some(fragment) if !fragment.trim().is_empty() => {
                format!("{}#{fragment}", runtime.runtime_did)
            }
            _ => runtime.runtime_did.clone(),
        };
        send_reply(runtime, &from_actor, &message.from, &message.id, &pong).await?;
        return Ok(());
    }

    let Some(fragment) = to.fragment.as_deref() else {
        warn!(from = %message.from, verb = %verb, "ignoring unfragmented non-ping RPC");
        return Ok(());
    };

    match (fragment, verb.as_str()) {
        ("root", ":ctx?") => {
            let payload = {
                let guard = root.lock().await;
                match runtime_ctx(runtime, &guard) {
                    Ok(ctx) => ok_tuple(ctx)?,
                    Err(error) => error_tuple(error.to_string())?,
                }
            };
            let from_actor = format!("{}#root", runtime.runtime_did);
            send_reply(runtime, &from_actor, &message.from, &message.id, &payload).await?;
        }
        ("root", ":register") => {
            let from_actor = format!("{}#root", runtime.runtime_did);
            let ctx = {
                let guard = root.lock().await;
                runtime_ctx(runtime, &guard)
            };
            let payload = match ctx {
                Ok(ctx) => encode_cbor(&term(":ctx", vec![ctx]))?,
                Err(error) => error_tuple(error.to_string())?,
            };
            send_reply(runtime, &from_actor, &message.from, &message.id, &payload).await?;
        }
        ("root", ":enter") => {
            info!(from = %message.from, fragment, verb = %verb, "handling root entry discovery");
            let from_actor = format!("{}#root", runtime.runtime_did);
            let payload = match raw_arg(&raw_args, 0) {
                None | Some(CborValue::Text(_)) => {
                    error_tuple("root :enter requires an entry ctx map")?
                }
                Some(CborValue::Map(_)) => {
                    let guard = root.lock().await;
                    match guard.start_room_url() {
                        Some(room) => encode_cbor(&term(":entrance", vec![ctext(&room)]))?,
                        None => encode_cbor(&term(
                            ":deny",
                            vec![ctext("root has no start room configured")],
                        ))?,
                    }
                }
                Some(_) => error_tuple("root :enter requires an entry ctx map")?,
            };
            send_reply(runtime, &from_actor, &message.from, &message.id, &payload).await?;
        }
        ("root", ":prop") => {
            let from_actor = format!("{}#root", runtime.runtime_did);
            let payload = {
                let mut guard = root.lock().await;
                let caller_is_owner = guard.is_owner(&message.from);
                match raw_text(&raw_args, 0) {
                    Some(key) if !key.is_empty() => {
                        const PROTECTED: &[&str] = &[
                            "owner",
                            "parent",
                            "parent-ctx",
                            "children",
                            "here",
                            "recovery-secret",
                            "lock-secret",
                            "locked",
                            "closed",
                            "ctx",
                            "src",
                            "dst",
                        ];
                        if PROTECTED.contains(&key) {
                            error_tuple(format!("protected prop '{key}'"))?
                        } else if raw_arg(&raw_args, 1).is_some() && !caller_is_owner {
                            error_tuple("only owners may set root props")?
                        } else {
                            let value = raw_text_rest(&raw_args, 1);
                            if raw_arg(&raw_args, 1).is_some() {
                                guard.set_root_prop(key, &value);
                                encode_cbor(&ctext(":ok"))?
                            } else {
                                ok_tuple(ctext(guard.root_prop(key).unwrap_or("(unset)")))?
                            }
                        }
                    }
                    _ => error_tuple("usage: :prop <key> [value]")?,
                }
            };
            send_reply(runtime, &from_actor, &message.from, &message.id, &payload).await?;
        }
        ("root", ":name?") => {
            let payload = ok_tuple(ctext("Ma IRC runtime"))?;
            let from_actor = format!("{}#root", runtime.runtime_did);
            send_reply(runtime, &from_actor, &message.from, &message.id, &payload).await?;
        }
        ("root", ":nick?") => {
            let payload = ok_tuple(ctext("root"))?;
            let from_actor = format!("{}#root", runtime.runtime_did);
            send_reply(runtime, &from_actor, &message.from, &message.id, &payload).await?;
        }
        ("root", ":description?") => {
            let payload = ok_tuple(ctext("Runtime trust anchor and entry root."))?;
            let from_actor = format!("{}#root", runtime.runtime_did);
            send_reply(runtime, &from_actor, &message.from, &message.id, &payload).await?;
        }
        ("root", ":kind?") => {
            let payload = ok_tuple(ctext("/ma/node/0.0.1"))?;
            let from_actor = format!("{}#root", runtime.runtime_did);
            send_reply(runtime, &from_actor, &message.from, &message.id, &payload).await?;
        }
        ("root", _) => {
            let reply_payload = error_tuple(format!(
                "unsupported #root command '{verb}' (try: :ctx?, :enter, :register, :prop)"
            ))?;
            let from_actor = format!("{}#root", runtime.runtime_did);
            send_reply(
                runtime,
                &from_actor,
                &message.from,
                &message.id,
                &reply_payload,
            )
            .await?;
        }

        _ => {
            info!(from = %message.from, fragment, verb = %verb, "handling room/exit command");

            let room_fragment = format!("#{fragment}");
            if verb == ":recycle" {
                let result = root
                    .lock()
                    .await
                    .recycle_entity(&message.from, &room_fragment);
                let payload = match result {
                    Ok(recycled) => {
                        if let RecycledEntity::Room { fragment, .. } = &recycled {
                            stop_room_bridge(runtime, fragment).await;
                        }
                        encode_cbor(&ctext(":ok"))?
                    }
                    Err(error) => error_tuple(error.to_string())?,
                };
                let from_actor = format!("{}{}", runtime.runtime_did, room_fragment);
                send_reply(runtime, &from_actor, &message.from, &message.id, &payload).await?;
                return Ok(());
            }

            if root.lock().await.has_passage(&room_fragment) {
                handle_passage_message(
                    runtime,
                    root,
                    &room_fragment,
                    &message.from,
                    &message.id,
                    &verb,
                    &raw_args,
                )
                .await?;
                return Ok(());
            }

            // Addressable exit children (#exit-…) only answer :traverse with
            // a traverse-ctx; every address in the reply is a full DID-URL.
            let exit_fragment = room_fragment.clone();
            let exit_reply = {
                let guard = root.lock().await;
                if guard.find_exit(&exit_fragment).is_none() {
                    None
                } else {
                    let payload = if verb == ":traverse" {
                        let did = traversal_did(&term_value);
                        match guard.exit_traverse(
                            &exit_fragment,
                            &message.from,
                            did.as_deref(),
                            &runtime.runtime_did,
                        ) {
                            Ok(reply) => encode_traverse_ok(&reply),
                            Err(error) => encode_command_result(Err(error)),
                        }
                    } else {
                        match verb.as_str() {
                            ":to?" => {
                                let target = guard
                                    .find_exit(&exit_fragment)
                                    .map(|(_, exit)| exit.target.clone());
                                match target {
                                    Some(target) => {
                                        let url = guard.room_url(&runtime.runtime_did, &target);
                                        encode_command_result(Ok(
                                            url.unwrap_or_else(|| "(none)".to_string())
                                        ))
                                    }
                                    None => encode_command_result(Err(anyhow!("exit not found"))),
                                }
                            }
                            ":name?" | ":nick?" => {
                                let name = guard
                                    .find_exit(&exit_fragment)
                                    .map(|(_, exit)| exit.name.clone());
                                match name {
                                    Some(name) => encode_command_result(Ok(name)),
                                    None => encode_command_result(Err(anyhow!("exit not found"))),
                                }
                            }
                            ":description?" => {
                                let description = guard
                                    .find_exit(&exit_fragment)
                                    .map(|(_, exit)| format!("An exit leading {}.", exit.name));
                                match description {
                                    Some(description) => encode_command_result(Ok(description)),
                                    None => encode_command_result(Err(anyhow!("exit not found"))),
                                }
                            }
                            ":kind?" => encode_command_result(Ok("/ma/exit/0.0.1".to_string())),
                            _ => encode_command_result(Err(anyhow!(
                                "unknown exit command '{verb}' (try: :traverse, :to?)"
                            ))),
                        }
                    };
                    Some(
                        payload.map(|bytes| {
                            (bytes, format!("{}{}", runtime.runtime_did, exit_fragment))
                        }),
                    )
                }
            };
            if let Some(exit_reply) = exit_reply {
                let (payload, from_actor) = exit_reply?;
                send_reply(runtime, &from_actor, &message.from, &message.id, &payload).await?;
                return Ok(());
            }

            // Room `:drop` capacity/presence pre-check before the avatar tells
            // the item to reparent itself into this room.
            if verb == ":drop" {
                let target = raw_text(&raw_args, 0).unwrap_or_default();
                let payload = {
                    let mut guard = root.lock().await;
                    match guard.entity_mut(&room_fragment) {
                        None => error_tuple("entity not found")?,
                        Some(room) => {
                            if !target.starts_with("did:") {
                                error_tuple("usage: :drop <item-did-url>")?
                            } else {
                                match room.can_drop(&message.from) {
                                    Ok(()) => encode_cbor(&ctext(":ok"))?,
                                    Err(error) => error_tuple(error.to_string())?,
                                }
                            }
                        }
                    }
                };
                send_reply(runtime, &message.to, &message.from, &message.id, &payload).await?;
                return Ok(());
            }

            // Child parent handshake: a thing/container announces this room as
            // its parent after `:set-parent`, or announces a new parent when
            // it leaves. The room admits or forgets the child and answers with
            // the `:child` acknowledgement that commits the move.
            if verb == ":parent" {
                let payload =
                    handle_room_parent_message(runtime, root, &room_fragment, message, &raw_args)
                        .await?;
                send_reply(runtime, &message.to, &message.from, &message.id, &payload).await?;
                return Ok(());
            }

            // Standard room entry handshake.
            if verb == ":enter" {
                // A bytes argument is a passage approval; anything else is a
                // direct entry (nick text or a self-sent ctx map).
                if let Some(CborValue::Bytes(approval)) = raw_arg(&raw_args, 0) {
                    let payload = handle_room_passage_enter(
                        runtime,
                        root,
                        &room_fragment,
                        &message.from,
                        approval,
                        raw_arg(&raw_args, 1),
                        &message.id,
                    )
                    .await?;
                    send_reply(runtime, &message.to, &message.from, &message.id, &payload).await?;
                    return Ok(());
                }
                let nick = match raw_arg(&raw_args, 0) {
                    None => String::new(),
                    Some(CborValue::Text(nick)) => nick.clone(),
                    Some(CborValue::Map(ctx)) => {
                        let map = CborValue::Map(ctx.clone());
                        text_field(&map, "nick")
                            .or_else(|| text_field(&map, "name"))
                            .unwrap_or("")
                            .to_string()
                    }
                    Some(_) => String::new(),
                };
                let entered = {
                    let mut guard = root.lock().await;
                    match guard.entity_mut(&room_fragment) {
                        Some(room) => match room.enter_record(&message.from, &nick) {
                            Ok((mut record, new)) => {
                                if let Some(CborValue::Map(_)) = raw_arg(&raw_args, 0) {
                                    if let Some(map) = raw_arg(&raw_args, 0) {
                                        if let Some(kind) = text_field(map, "kind") {
                                            record.kind = kind.to_string();
                                        }
                                        if let Some(protocol) = text_field(map, "protocol") {
                                            record.protocol = protocol.to_string();
                                        }
                                        if let Some(name) = text_field(map, "name") {
                                            record.name = name.to_string();
                                        }
                                        if let Some(nick) = text_field(map, "nick") {
                                            record.nick = nick.to_string();
                                            record.ctx = nick.to_string();
                                        }
                                        if let Some(description) = text_field(map, "description") {
                                            record.description = description.to_string();
                                        }
                                        if let Some(visible) = text_field(map, "visible") {
                                            record.visible = visible != "false";
                                        }
                                        room.presence.insert(record.did.clone(), record.clone());
                                    }
                                }
                                Ok((record, new, room.room_rev))
                            }
                            Err(error) => Err(error),
                        },
                        None => Err(anyhow!("entity not found")),
                    }
                };
                let payload = match entered {
                    Ok((record, _new, _rev)) => {
                        match enter_room_channel(
                            runtime,
                            root,
                            &room_fragment,
                            &message.from,
                            &nick,
                        )
                        .await
                        {
                            Ok(()) => {
                                let actor = format!("{}{}", runtime.runtime_did, room_fragment);
                                let ctx = child_ctx_for_presence(&actor, &record, None);
                                ok_tuple(ctx)
                            }
                            Err(error) => error_tuple(error.to_string()),
                        }
                    }
                    Err(error) => error_tuple(error.to_string()),
                }?;
                send_reply(runtime, &message.to, &message.from, &message.id, &payload).await?;
                return Ok(());
            }

            // Room presentation ctx (lambda-ma room-ctx).
            if verb == ":look" {
                let payload = {
                    let guard = root.lock().await;
                    match guard.room_snapshot(&room_fragment) {
                        Some(snapshot) => encode_room_ctx(&runtime.runtime_did, &guard, &snapshot),
                        None => error_tuple("entity not found"),
                    }
                }?;
                send_reply(runtime, &message.to, &message.from, &message.id, &payload).await?;
                return Ok(());
            }

            if matches!(verb.as_str(), ":who?" | ":occupants?" | ":things?") {
                let payload = {
                    let guard = root.lock().await;
                    match guard.room_snapshot(&room_fragment) {
                        Some(snapshot) => {
                            let actor = format!("{}{}", runtime.runtime_did, room_fragment);
                            let is_people = matches!(verb.as_str(), ":who?" | ":occupants?");
                            let entries = snapshot
                                .presence
                                .iter()
                                .filter(|presence| presence.visible)
                                .map(|presence| child_ctx_for_presence(&actor, presence, None))
                                .chain(
                                    snapshot
                                        .children
                                        .iter()
                                        .filter(|child| child.visible)
                                        .filter(|child| {
                                            !is_people
                                                || matches!(child.kind.as_str(), "agent" | "h00man")
                                        })
                                        .map(|child| child_ctx_for_presence(&actor, child, None)),
                                )
                                .collect::<Vec<_>>();
                            ok_tuple(CborValue::Array(entries))
                        }
                        None => error_tuple("entity not found"),
                    }
                }?;
                send_reply(runtime, &message.to, &message.from, &message.id, &payload).await?;
                return Ok(());
            }

            if verb == ":exits?" {
                let payload = {
                    let guard = root.lock().await;
                    match guard.room_snapshot(&room_fragment) {
                        Some(snapshot) => {
                            let entries = snapshot
                                .exits
                                .iter()
                                .map(|exit| {
                                    let actor = exit.passage_url.clone();
                                    ctx_map(vec![
                                        ("actor", ctext(&actor)),
                                        ("kind", ctext("passage")),
                                        ("protocol", ctext("/ma/passage/0.0.1")),
                                        ("name", ctext(&exit.name)),
                                        ("nick", ctext(&exit.name)),
                                        (
                                            "description",
                                            ctext(&format!("An exit leading {}.", exit.name)),
                                        ),
                                    ])
                                })
                                .collect::<Vec<_>>();
                            ok_tuple(CborValue::Array(entries))
                        }
                        None => error_tuple("entity not found"),
                    }
                }?;
                send_reply(runtime, &message.to, &message.from, &message.id, &payload).await?;
                return Ok(());
            }

            if verb == ":children?" {
                let payload = {
                    let guard = root.lock().await;
                    let caller_is_owner = guard.is_owner(&message.from);
                    match guard.room_snapshot(&room_fragment) {
                        Some(snapshot) => {
                            if !caller_is_owner
                                && snapshot.owner.as_deref() != Some(message.from.as_str())
                            {
                                error_tuple("forbidden")
                            } else {
                                let actor = format!("{}{}", runtime.runtime_did, room_fragment);
                                let children = snapshot
                                    .presence
                                    .iter()
                                    .filter(|presence| presence.visible)
                                    .chain(snapshot.children.iter().filter(|child| child.visible))
                                    .map(|child| {
                                        (
                                            ctext(&child.did),
                                            child_ctx_for_presence(&actor, child, None),
                                        )
                                    })
                                    .collect::<Vec<_>>();
                                ok_tuple(CborValue::Map(children))
                            }
                        }
                        None => error_tuple("entity not found"),
                    }
                }?;
                send_reply(runtime, &message.to, &message.from, &message.id, &payload).await?;
                return Ok(());
            }

            // Standard lambda-ma `dig`: build a passage (and destination room).
            if verb == ":dig" {
                let tokens = args.iter().map(String::as_str).collect::<Vec<_>>();
                let result = root
                    .lock()
                    .await
                    .dig_passage(&message.from, &room_fragment, &tokens);
                match result {
                    Ok(outcome) => {
                        // Rebinding an existing passage is a local rename, not a
                        // dig: it must not trigger the room's `:dig` broadcast
                        // (which makes clients narrate and walk the exit).
                        if !outcome.rebind {
                            let source_ctx = {
                                let guard = root.lock().await;
                                guard
                                    .room_snapshot(&outcome.source_fragment)
                                    .and_then(|snapshot| {
                                        let actor = format!(
                                            "{}{}",
                                            runtime.runtime_did, outcome.source_fragment
                                        );
                                        snapshot
                                            .presence
                                            .iter()
                                            .find(|presence| presence.did == message.from)
                                            .map(|presence| {
                                                child_ctx_for_presence(&actor, presence, None)
                                            })
                                    })
                                    .unwrap_or_else(|| ctext(&message.from))
                            };
                            let event = event_term(":dig", source_ctx, Some(&outcome.direction));
                            let presence = root
                                .lock()
                                .await
                                .room_snapshot(&outcome.source_fragment)
                                .map(|snapshot| snapshot.presence)
                                .unwrap_or_default();
                            let from_actor =
                                format!("{}{}", runtime.runtime_did, outcome.source_fragment);
                            broadcast_terms(runtime, &from_actor, &presence, &[event]).await;
                        }
                        let payload = ok_tuple(ctext(&outcome.message))?;
                        send_reply(runtime, &message.to, &message.from, &message.id, &payload)
                            .await?;
                    }
                    Err(error) => {
                        let payload = error_tuple(error.to_string())?;
                        send_reply(runtime, &message.to, &message.from, &message.id, &payload)
                            .await?;
                    }
                }
                return Ok(());
            }

            if verb == ":exit" {
                let payload = {
                    let name = raw_text(&raw_args, 0).unwrap_or_default();
                    let passage_url = raw_text(&raw_args, 1).unwrap_or_default();
                    let mut guard = root.lock().await;
                    match guard.register_exit(&message.from, &room_fragment, name, passage_url) {
                        Ok(()) => {
                            let from_actor = format!("{}{}", runtime.runtime_did, room_fragment);
                            let should_notify = guard.can_route_passage(passage_url);
                            drop(guard);
                            if should_notify {
                                let notice = term(":endpoint", vec![ctext(&from_actor)]);
                                let _ = send_term(runtime, &from_actor, passage_url, &notice).await;
                            }
                            encode_cbor(&ctext(":ok"))
                        }
                        Err(error) => error_tuple(error.to_string()),
                    }
                }?;
                send_reply(runtime, &message.to, &message.from, &message.id, &payload).await?;
                return Ok(());
            }

            if verb == ":fill" {
                let payload = match raw_arg(&raw_args, 0) {
                    Some(CborValue::Bytes(broadcast)) => {
                        match verifier(runtime).verify_any(broadcast).await {
                            Ok((passage_url, fill_payload))
                                if text_field(&fill_payload, "fill") == Some("passage") =>
                            {
                                match bytes_field(&fill_payload, "request") {
                                    Some(request_bytes) => {
                                        match verifier(runtime).verify_any(request_bytes).await {
                                            Ok((_, request_payload))
                                                if text_field(&request_payload, "passage")
                                                    == Some(passage_url.as_str()) =>
                                            {
                                                let passage_fragment = passage_url
                                                    .split_once('#')
                                                    .map(|(_, fragment)| format!("#{fragment}"))
                                                    .unwrap_or_default();
                                                let mut guard = root.lock().await;
                                                if let Some(room) = guard.entity_mut(&room_fragment)
                                                {
                                                    room.exits.retain(|exit| {
                                                        exit.passage_fragment() != passage_fragment
                                                            && exit.passage_url != passage_url
                                                    });
                                                    encode_cbor(&ctext(":ok"))
                                                } else {
                                                    error_tuple("entity not found")
                                                }
                                            }
                                            _ => error_tuple("fill request does not name passage"),
                                        }
                                    }
                                    None => error_tuple("fill-broadcast is missing request"),
                                }
                            }
                            _ => error_tuple("invalid fill-broadcast"),
                        }
                    }
                    _ => {
                        let direction = raw_text(&raw_args, 0).unwrap_or_default();
                        let mut guard = root.lock().await;
                        match guard.fill_exit(&message.from, &room_fragment, direction) {
                            Ok(passage_url) => {
                                if let Some(passage_url) = passage_url {
                                    let from_actor =
                                        format!("{}{}", runtime.runtime_did, room_fragment);
                                    let request_fields = ctx_map(vec![
                                        ("fill", ctext("passage")),
                                        ("passage", ctext(&passage_url)),
                                        ("requestedAt", cuint(now_secs())),
                                        ("expiresAt", cuint(now_secs() + 60)),
                                    ]);
                                    if let Ok(signed) = sign_statement(
                                        &runtime.signing_key,
                                        &from_actor,
                                        &request_fields,
                                    ) {
                                        let notice = term(":fill", vec![cbytes(&signed)]);
                                        drop(guard);
                                        if root.lock().await.can_route_passage(&passage_url) {
                                            let _ = send_term(
                                                runtime,
                                                &from_actor,
                                                &passage_url,
                                                &notice,
                                            )
                                            .await;
                                        }
                                    }
                                }
                                encode_cbor(&ctext(":ok"))
                            }
                            Err(error) => error_tuple(error.to_string()),
                        }
                    }
                }?;
                send_reply(runtime, &message.to, &message.from, &message.id, &payload).await?;
                return Ok(());
            }

            if verb == ":prop" {
                let payload = {
                    let mut guard = root.lock().await;
                    let caller = message.from.as_str();
                    let caller_is_owner = guard.is_owner(caller);
                    match raw_text(&raw_args, 0) {
                        Some(key) if !key.is_empty() => {
                            const PROTECTED: &[&str] = &[
                                "owner",
                                "parent",
                                "parent-ctx",
                                "children",
                                "here",
                                "recovery-secret",
                                "lock-secret",
                                "locked",
                                "closed",
                                "ctx",
                                "src",
                                "dst",
                            ];
                            if PROTECTED.contains(&key) {
                                error_tuple(format!("protected prop '{key}'"))
                            } else if guard.room_snapshot(&room_fragment).is_none() {
                                error_tuple("entity not found")
                            } else {
                                let room = guard.entity_mut(&room_fragment).expect("room exists");
                                let room_owner = room.owner().map(str::to_string);
                                if raw_arg(&raw_args, 1).is_none() {
                                    ok_tuple(ctext(room.get_prop(key).unwrap_or("(unset)")))
                                } else if room_owner.is_none()
                                    || (room_owner.as_deref() != Some(caller) && !caller_is_owner)
                                {
                                    error_tuple("only the room owner may set props")
                                } else {
                                    let value = raw_text_rest(&raw_args, 1);
                                    room.set_prop(key, &value);
                                    encode_cbor(&ctext(":ok"))
                                }
                            }
                        }
                        _ => error_tuple("usage: :prop <key> [value]"),
                    }
                }?;
                send_reply(runtime, &message.to, &message.from, &message.id, &payload).await?;
                return Ok(());
            }

            if verb == ":owner?" || verb == ":owner" {
                let payload = {
                    let guard = root.lock().await;
                    match guard.room_snapshot(&room_fragment) {
                        Some(snapshot) => {
                            ok_tuple(ctext(snapshot.owner.as_deref().unwrap_or("(none)")))
                        }
                        None => error_tuple("entity not found"),
                    }
                }?;
                send_reply(runtime, &message.to, &message.from, &message.id, &payload).await?;
                return Ok(());
            }

            if verb == ":claim" {
                let payload = {
                    let mut guard = root.lock().await;
                    let secret = raw_text(&raw_args, 0).unwrap_or_default();
                    match guard.claim_room(&message.from, &room_fragment, secret) {
                        Ok(()) => encode_cbor(&ctext(":ok")),
                        Err(error) => error_tuple(error.to_string()),
                    }
                }?;
                send_reply(runtime, &message.to, &message.from, &message.id, &payload).await?;
                return Ok(());
            }

            if verb == ":narrate" {
                let payload = {
                    let text = raw_text(&raw_args, 0).unwrap_or_default().to_string();
                    let allowed = if let Some(CborValue::Bytes(approval)) = raw_arg(&raw_args, 1) {
                        match verifier(runtime).verify_any(approval).await {
                            Ok((_, approval_payload)) => {
                                text_field(&approval_payload, "destination")
                                    == Some(message.to.as_str())
                                    || bytes_field(&approval_payload, "attestation")
                                        .and_then(|bytes| {
                                            verifier(runtime).verify_local(bytes).ok()
                                        })
                                        .map(|(_, payload)| {
                                            text_field(&payload, "location")
                                                == Some(message.to.as_str())
                                        })
                                        .unwrap_or(false)
                            }
                            Err(_) => false,
                        }
                    } else {
                        let guard = root.lock().await;
                        let is_owner = guard.is_owner(&message.from);
                        guard
                            .room_snapshot(&room_fragment)
                            .map(|snapshot| {
                                is_owner || snapshot.owner.as_deref() == Some(message.from.as_str())
                            })
                            .unwrap_or(false)
                    };
                    if !allowed {
                        error_tuple("not authorised to narrate")
                    } else {
                        let presence = root
                            .lock()
                            .await
                            .room_snapshot(&room_fragment)
                            .map(|snapshot| snapshot.presence)
                            .unwrap_or_default();
                        let from_actor = format!("{}{}", runtime.runtime_did, room_fragment);
                        let event = term(":event", vec![ctext(":narrate"), ctext(&text)]);
                        broadcast_terms(runtime, &from_actor, &presence, &[event]).await;
                        encode_cbor(&ctext(":ok"))
                    }
                }?;
                send_reply(runtime, &message.to, &message.from, &message.id, &payload).await?;
                return Ok(());
            }

            if verb == ":leave" {
                let payload = match raw_arg(&raw_args, 0) {
                    None => {
                        let mut guard = root.lock().await;
                        if let Some(room) = guard.entity_mut(&room_fragment) {
                            room.leave(&message.from);
                        }
                        drop(guard);
                        let sender = runtime
                            .irc_bridges
                            .lock()
                            .await
                            .get(&room_fragment)
                            .cloned();
                        if let Some(sender) = sender {
                            let _ = sender
                                .send(BridgeMessage::LeaveActor {
                                    did: message.from.clone(),
                                })
                                .await;
                        }
                        encode_cbor(&ctext(":ok"))
                    }
                    Some(CborValue::Bytes(bytes)) => {
                        handle_room_leave_bytes(runtime, root, &room_fragment, &message.from, bytes)
                            .await
                    }
                    Some(_) => error_tuple("invalid :leave argument"),
                }?;
                send_reply(runtime, &message.to, &message.from, &message.id, &payload).await?;
                return Ok(());
            }

            let command = command_input(&verb, &args);
            let mut result =
                root.lock()
                    .await
                    .room_command(&message.from, &room_fragment, &command);

            if result.is_ok() {
                match verb.as_str() {
                    ":irc-connect" => {
                        // Activation is done in the room state; now connect every
                        // occupant already present.
                        if let Some((fragment, binding, presence)) =
                            root.lock().await.room_irc_joinable(&room_fragment)
                        {
                            let sender = bridge_sender_for(runtime, root, &fragment, binding).await;
                            for occupant in presence {
                                let _ = sender
                                    .send(BridgeMessage::JoinActor {
                                        did: occupant.did,
                                        ctx: occupant.ctx,
                                        reply: None,
                                    })
                                    .await;
                            }
                        }
                    }
                    ":say" | ":emote" => {
                        let emote = verb == ":emote";
                        let text = args.join(" ");
                        let connected = root
                            .lock()
                            .await
                            .room_irc_joinable(&room_fragment)
                            .is_some();
                        if connected {
                            let joined = root
                                .lock()
                                .await
                                .room_irc_has_mirror(&room_fragment, &message.from);
                            if !joined {
                                result = Err(anyhow!(
                                    "not connected to the IRC channel; use :irc-connect"
                                ));
                            } else {
                                let sender = runtime
                                    .irc_bridges
                                    .lock()
                                    .await
                                    .get(&room_fragment)
                                    .cloned();
                                match sender {
                                    Some(sender) => {
                                        let channel = root
                                            .lock()
                                            .await
                                            .room_irc_channel(&room_fragment)
                                            .unwrap_or_default();
                                        let _ = sender
                                            .send(BridgeMessage::Say {
                                                did: message.from.clone(),
                                                text,
                                                emote,
                                            })
                                            .await;
                                        result = Ok(format!("sent to {channel}"));
                                    }
                                    None => {
                                        result = Err(anyhow!(
                                        "IRC channel is not active in this room; use :irc-connect"
                                    ))
                                    }
                                }
                            }
                        } else {
                            result = match broadcast_room_speech(
                                runtime,
                                root,
                                &room_fragment,
                                &message.from,
                                &text,
                                emote,
                            )
                            .await
                            {
                                Ok(()) => Ok("ok".to_string()),
                                Err(error) => Err(error),
                            };
                        }
                    }
                    ":irc-disconnect" => {
                        // room_command already deactivated the channel; now stop
                        // the bridge so every session quits the channel.
                        stop_room_bridge(runtime, &room_fragment).await;
                        let mut guard = root.lock().await;
                        if let Some(room) = guard.entity_mut(&room_fragment) {
                            room.deactivate_irc();
                        }
                    }
                    ":leave" => {
                        let sender = runtime
                            .irc_bridges
                            .lock()
                            .await
                            .get(&room_fragment)
                            .cloned();
                        if let Some(sender) = sender {
                            let _ = sender
                                .send(BridgeMessage::LeaveActor {
                                    did: message.from.clone(),
                                })
                                .await;
                        }
                    }
                    _ => {}
                }
            }

            let reply_payload = if matches!(verb.as_str(), ":say" | ":emote") && result.is_ok() {
                encode_cbor(&ctext(":ok"))?
            } else {
                encode_command_result(result)?
            };
            let from_actor = format!("{}#{fragment}", runtime.runtime_did);
            send_reply(
                runtime,
                &from_actor,
                &message.from,
                &message.id,
                &reply_payload,
            )
            .await?;
        }
    }

    Ok(())
}

fn parse_term(term: &CborValue) -> Result<(String, Vec<String>, Vec<CborValue>)> {
    match term {
        CborValue::Text(atom) => Ok((atom.clone(), Vec::new(), Vec::new())),
        CborValue::Array(items) => {
            let Some(CborValue::Text(atom)) = items.first() else {
                return Err(anyhow!("invalid RPC tuple head"));
            };
            let raw_args = items.iter().skip(1).cloned().collect::<Vec<_>>();
            let args = raw_args
                .iter()
                .filter_map(|item| match item {
                    CborValue::Text(text) => Some(text.clone()),
                    _ => None,
                })
                .collect::<Vec<_>>();
            Ok((atom.clone(), args, raw_args))
        }
        _ => Err(anyhow!("invalid RPC term")),
    }
}

fn raw_arg(args: &[CborValue], index: usize) -> Option<&CborValue> {
    args.get(index)
}

fn raw_text(args: &[CborValue], index: usize) -> Option<&str> {
    match args.get(index)? {
        CborValue::Text(text) => Some(text.as_str()),
        _ => None,
    }
}

/// Join every text argument from `start` onward with single spaces. RPC
/// callers send multi-word values as separate text arguments, so `:prop
/// description here? as some words` must not discard everything after the
/// first word.
fn raw_text_rest(args: &[CborValue], start: usize) -> String {
    args.iter()
        .skip(start)
        .filter_map(|item| match item {
            CborValue::Text(text) => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The `:traverse` payload is `[{did, parent}, …]`; `parse_term` drops
/// maps, so the traveller DID is read from the raw term.
fn traversal_did(term: &CborValue) -> Option<String> {
    let CborValue::Array(items) = term else {
        return None;
    };
    let CborValue::Map(entries) = items.get(1)? else {
        return None;
    };
    entries.iter().find_map(|(key, value)| {
        let CborValue::Text(k) = key else {
            return None;
        };
        if k != "did" {
            return None;
        }
        let CborValue::Text(did) = value else {
            return None;
        };
        Some(did.clone())
    })
}

fn command_input(verb: &str, args: &[String]) -> String {
    std::iter::once(verb)
        .chain(args.iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join(" ")
}

fn encode_command_result(result: Result<String>) -> Result<Vec<u8>> {
    let (status, text) = match result {
        Ok(text) => (":ok", text),
        Err(error) => (":error", error.to_string()),
    };
    let tuple = CborValue::Array(vec![
        CborValue::Text(status.to_string()),
        CborValue::Text(text),
    ]);
    let mut payload = Vec::new();
    ciborium::ser::into_writer(&tuple, &mut payload).context("encoding command reply")?;
    Ok(payload)
}

pub(crate) fn ctext(value: &str) -> CborValue {
    CborValue::Text(value.to_string())
}

pub(crate) fn cint(value: i64) -> CborValue {
    CborValue::Integer(ciborium::value::Integer::from(value))
}

fn ok_tuple(payload: CborValue) -> Result<Vec<u8>> {
    let tuple = CborValue::Array(vec![CborValue::Text(":ok".to_string()), payload]);
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&tuple, &mut bytes).context("encoding ok reply")?;
    Ok(bytes)
}

pub(crate) fn ctx_map(fields: Vec<(&str, CborValue)>) -> CborValue {
    CborValue::Map(fields.into_iter().map(|(k, v)| (ctext(k), v)).collect())
}

fn encode_traverse_ok(reply: &TraverseReply) -> Result<Vec<u8>> {
    ok_tuple(ctx_map(vec![
        ("did", ctext(&reply.did)),
        ("parent", ctext(&reply.parent)),
        ("text", ctext(&reply.text)),
        ("exit", ctext(&reply.exit)),
        ("direction", ctext(&reply.direction)),
    ]))
}

fn room_ctx_map(runtime_did: &str, snapshot: &RoomSnapshot) -> CborValue {
    let room_actor = room_actor_url(runtime_did, &snapshot.fragment);

    let mut children: Vec<(CborValue, CborValue)> = Vec::new();
    for presence in &snapshot.presence {
        if !presence.visible {
            continue;
        }
        children.push((
            ctext(&presence.did),
            child_ctx_for_presence(&room_actor, presence, None),
        ));
    }
    for child in &snapshot.children {
        if !child.visible || snapshot.presence.iter().any(|entry| entry.did == child.did) {
            continue;
        }
        children.push((
            ctext(&child.did),
            child_ctx_for_presence(&room_actor, child, None),
        ));
    }
    let mut exits: Vec<(CborValue, CborValue)> = Vec::new();
    for exit in &snapshot.exits {
        exits.push((ctext(&exit.name), ctext(&exit.passage_url)));
    }

    let mut fields = vec![
        ("protocol", ctext("/ma/room/0.0.1")),
        ("kind", ctext("room")),
        ("actor", ctext(&room_actor)),
        ("parent", ctext(&format!("{runtime_did}#root"))),
        ("rev", cuint(snapshot.rev)),
        ("name", ctext(&snapshot.name)),
        ("nick", ctext(&snapshot.name)),
        ("description", ctext(&snapshot.description)),
        ("children", CborValue::Map(children)),
        ("exits", CborValue::Map(exits)),
    ];
    if let Some(owner) = &snapshot.owner {
        fields.push(("owner", ctext(owner)));
    }
    ctx_map(fields)
}

fn encode_room_ctx(
    runtime_did: &str,
    _root: &RootActor,
    snapshot: &RoomSnapshot,
) -> Result<Vec<u8>> {
    ok_tuple(room_ctx_map(runtime_did, snapshot))
}

fn same_actor_ref(runtime_did: &str, left: &str, right: &str) -> bool {
    let canonical = |actor: &str| {
        if actor.starts_with('#') {
            format!("{runtime_did}{actor}")
        } else {
            actor.to_string()
        }
    };
    !left.is_empty() && canonical(left) == canonical(right)
}

/// Handle a child's `:parent` announcement for a room: admit it when this room
/// is the named parent, otherwise forget it as a departing child. The room's
/// `:child` acknowledgement is what lets the child commit the reparent.
async fn handle_room_parent_message(
    runtime: &RpcRuntime,
    root: &Arc<tokio::sync::Mutex<RootActor>>,
    room_fragment: &str,
    message: &Message,
    raw_args: &[CborValue],
) -> Result<Vec<u8>> {
    let Some(ctx) = raw_arg(raw_args, 0) else {
        return error_tuple("usage: :parent [ctx]");
    };
    if !matches!(ctx, CborValue::Map(_)) {
        return error_tuple("parent ctx must be a map");
    }
    let actor = text_field(ctx, "actor")
        .unwrap_or_default()
        .trim()
        .to_string();
    if !actor.starts_with("did:") || !same_actor_ref(&runtime.runtime_did, &actor, &message.from) {
        return error_tuple("parent ctx actor must match sender");
    }
    // A bare avatar DID is a valid parent (a held item's parent has no
    // fragment), so only reject a non-empty value that is not a DID at all.
    let parent = text_field(ctx, "parent")
        .unwrap_or_default()
        .trim()
        .to_string();
    if !parent.is_empty() && !parent.starts_with("did:") {
        return error_tuple("parent ctx parent must be a DID-URL");
    }
    let room_actor = room_actor_url(&runtime.runtime_did, room_fragment);

    if parent == room_actor {
        let kind = text_field(ctx, "kind")
            .unwrap_or_default()
            .trim()
            .to_string();
        let protocol = text_field(ctx, "protocol")
            .unwrap_or_default()
            .trim()
            .to_string();
        let name = text_field(ctx, "name")
            .unwrap_or_default()
            .trim()
            .to_string();
        let nick = text_field(ctx, "nick")
            .unwrap_or_default()
            .trim()
            .to_string();
        let description = text_field(ctx, "description")
            .unwrap_or_default()
            .trim()
            .to_string();
        if kind.is_empty()
            || protocol.is_empty()
            || name.is_empty()
            || nick.is_empty()
            || description.is_empty()
        {
            return error_tuple(
                "child ctx must include actor, parent, kind, protocol, name, nick, description",
            );
        }
        let visible = text_field(ctx, "visible")
            .map(|value| value != "false")
            .unwrap_or(true);
        let rev = u64_field(ctx, "rev").unwrap_or(0);
        let record = PresenceRecord {
            did: actor.clone(),
            ctx: nick.clone(),
            kind,
            protocol,
            name,
            nick,
            description,
            rev,
            visible,
        };
        let (stored, changed, recipients, snapshot) = {
            let mut guard = root.lock().await;
            let Some(room) = guard.entity_mut(room_fragment) else {
                return error_tuple("entity not found");
            };
            let (stored, changed) = match room.admit_child(record) {
                Ok(admitted) => admitted,
                Err(error) => return error_tuple(error.to_string()),
            };
            let recipients = room.presence.values().cloned().collect::<Vec<_>>();
            let snapshot = guard.room_snapshot(room_fragment);
            (stored, changed, recipients, snapshot)
        };
        let child_ctx = child_ctx_for_presence(&room_actor, &stored, None);
        let mut ack_ctx = child_ctx.clone();
        if let Some(snapshot) = &snapshot {
            map_insert(
                &mut ack_ctx,
                "parent-ctx",
                room_ctx_map(&runtime.runtime_did, snapshot),
            );
        }
        if let Err(error) =
            send_unsolicited_term(runtime, &room_actor, &actor, &term(":child", vec![ack_ctx]))
                .await
        {
            warn!(error = %error, child = %actor, "failed to send :child acknowledgement");
        }
        if changed {
            broadcast_terms(
                runtime,
                &room_actor,
                &recipients,
                &[event_term(":child-ctx", child_ctx, None)],
            )
            .await;
        }
        return encode_cbor(&ctext(":ok"));
    }

    let (removed, recipients) = {
        let mut guard = root.lock().await;
        let Some(room) = guard.entity_mut(room_fragment) else {
            return error_tuple("entity not found");
        };
        let removed = room.remove_child(&actor);
        let recipients = room.presence.values().cloned().collect::<Vec<_>>();
        (removed, recipients)
    };
    if let Some(removed) = removed {
        let child_ctx = child_ctx_for_presence(&room_actor, &removed, None);
        broadcast_terms(
            runtime,
            &room_actor,
            &recipients,
            &[event_term(":leave", child_ctx, None)],
        )
        .await;
    }
    encode_cbor(&ctext(":ok"))
}

pub(crate) fn room_actor_url(runtime_did: &str, fragment: &str) -> String {
    format!("{runtime_did}{fragment}")
}

pub(crate) fn irc_fake_actor(runtime_did: &str, nick: &str) -> String {
    let safe: String = nick
        .to_lowercase()
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '-'
            }
        })
        .collect();
    let safe = &safe[..safe.len().min(48)];
    format!("{runtime_did}#irc-{safe}")
}

pub(crate) fn child_ctx_for_presence(
    room_actor: &str,
    presence: &PresenceRecord,
    nick_override: Option<&str>,
) -> CborValue {
    let nick = nick_override.unwrap_or_else(|| presence.display_nick());
    let mut fields = vec![
        ("actor", ctext(&presence.did)),
        ("did", ctext(&presence.did)),
        ("parent", ctext(room_actor)),
        ("kind", ctext(&presence.kind)),
        ("protocol", ctext(&presence.protocol)),
        (
            "name",
            ctext(if presence.name.is_empty() {
                nick
            } else {
                &presence.name
            }),
        ),
        ("nick", ctext(nick)),
        (
            "description",
            ctext(if presence.description.is_empty() {
                "A direct DID presence."
            } else {
                &presence.description
            }),
        ),
        ("rev", cuint(presence.rev)),
    ];
    if !presence.visible {
        fields.push(("visible", ctext("false")));
    }
    ctx_map(fields)
}

pub(crate) fn child_ctx_for_irc_fake(
    runtime_did: &str,
    room_fragment: &str,
    nick: &str,
) -> CborValue {
    let actor = irc_fake_actor(runtime_did, nick);
    let room_actor = room_actor_url(runtime_did, room_fragment);
    ctx_map(vec![
        ("actor", ctext(&actor)),
        ("did", ctext(&actor)),
        ("parent", ctext(&room_actor)),
        ("kind", ctext("h00man")),
        ("protocol", ctext("/ma/agent/0.0.1")),
        ("name", ctext(nick)),
        ("nick", ctext(nick)),
        ("description", ctext("An IRC user in the channel.")),
        ("rev", cint(1)),
    ])
}

/// Build a room event term in the `[:event, <verb>, <ctx>, …]` envelope.
/// The envelope keeps room broadcasts distinct from direct `:say`/`:emote`
/// terms, which zscheme dispatches differently.
pub(crate) fn event_term(verb: &str, ctx: CborValue, text: Option<&str>) -> CborValue {
    let mut items = vec![ctext(":event"), ctext(verb), ctx];
    if let Some(text) = text {
        items.push(ctext(text));
    }
    CborValue::Array(items)
}

async fn send_reply(
    runtime: &RpcRuntime,
    from_actor: &str,
    to_actor: &str,
    reply_to_id: &str,
    payload: &[u8],
) -> Result<()> {
    let reply = Message::new_reply(
        from_actor,
        to_actor,
        MESSAGE_TYPE_MESSAGE,
        CONTENT_TYPE_TERM,
        payload,
        reply_to_id,
        &runtime.signing_key,
    )
    .context("building RPC reply")?;

    debug!(
        from = from_actor,
        to = to_actor,
        reply_to = reply_to_id,
        message_type = MESSAGE_TYPE_MESSAGE,
        "sending reply"
    );
    runtime
        .send_message_to(to_actor, &reply)
        .await
        .context("sending RPC reply")
}

/// Get (creating if needed) the bridge command channel for an IRC-bound room.
async fn bridge_sender_for(
    runtime: &RpcRuntime,
    root: &Arc<tokio::sync::Mutex<RootActor>>,
    room_fragment: &str,
    binding: IrcBinding,
) -> mpsc::Sender<BridgeMessage> {
    let mut registry = runtime.irc_bridges.lock().await;
    if let Some(existing) = registry.get(room_fragment) {
        return existing.clone();
    }
    let sender = spawn_room_bridge(
        runtime.clone(),
        root.clone(),
        room_fragment.to_string(),
        binding,
    );
    registry.insert(room_fragment.to_string(), sender.clone());
    sender
}

async fn stop_room_bridge(runtime: &RpcRuntime, room_fragment: &str) {
    let sender = runtime.irc_bridges.lock().await.remove(room_fragment);
    if let Some(sender) = sender {
        let _ = sender.send(BridgeMessage::Stop).await;
    }
}

/// When the room is IRC-bound and active, make sure its bridge exists and
/// ask it to connect `did` to the channel under the occupant's own nick. The
/// join is awaited so the entry result reflects whether the nick was accepted.
async fn maybe_join_room_channel(
    runtime: &RpcRuntime,
    root: &Arc<tokio::sync::Mutex<RootActor>>,
    room_ref: &str,
    did: &str,
    ctx: &str,
) -> Result<()> {
    let Some((fragment, binding, _)) = root.lock().await.room_irc_joinable(room_ref) else {
        return Ok(());
    };
    let sender = bridge_sender_for(runtime, root, &fragment, binding).await;
    let (reply, reply_rx) = oneshot::channel();
    sender
        .send(BridgeMessage::JoinActor {
            did: did.to_string(),
            ctx: ctx.to_string(),
            reply: Some(reply),
        })
        .await
        .map_err(|_| anyhow!("IRC bridge is not available"))?;
    reply_rx
        .await
        .map_err(|_| anyhow!("IRC bridge did not respond"))?
        .map_err(anyhow::Error::msg)
}

/// Entry into a channel room is itself a join. On join failure, roll back the
/// just-committed presence and tell the caller their nick could not be accepted.
async fn enter_room_channel(
    runtime: &RpcRuntime,
    root: &Arc<tokio::sync::Mutex<RootActor>>,
    room_ref: &str,
    did: &str,
    nick: &str,
) -> Result<()> {
    if let Err(error) = maybe_join_room_channel(runtime, root, room_ref, did, nick).await {
        let (fragment, label) = {
            let mut guard = root.lock().await;
            let fragment = guard
                .fragment_for(room_ref)
                .unwrap_or_else(|| room_ref.to_string());
            let label = if let Some(room) = guard.entity_mut(&fragment) {
                // A re-entry whose nick change was rejected keeps the previous,
                // still-valid nick; a first entry that failed has no prior
                // presence to restore and is simply removed.
                match room.irc_mirror_nick(did).map(str::to_string) {
                    Some(previous) => {
                        let _ = room.enter(did, &previous);
                    }
                    None => room.leave(did),
                }
                room.label.clone()
            } else {
                fragment.clone()
            };
            (fragment, label)
        };
        send_nick_rejected_say(runtime, &fragment, &label, did).await;
        return Err(error);
    }
    Ok(())
}

/// An unsolicited `:say` from the room telling the caller their nick was not
/// accepted, so the rejection is visible even when the `:enter` reply is
/// consumed as a plain error.
async fn send_nick_rejected_say(runtime: &RpcRuntime, fragment: &str, label: &str, did: &str) {
    let room_actor = room_actor_url(&runtime.runtime_did, fragment);
    let ctx = ctx_map(vec![
        ("actor", ctext(&room_actor)),
        ("parent", ctext(&format!("{}#root", runtime.runtime_did))),
        ("kind", ctext("room")),
        ("protocol", ctext("/ma/room/0.0.1")),
        ("name", ctext(label)),
        ("nick", ctext(label)),
    ]);
    let term = event_term(":say", ctx, Some("your nick cannot be accepted"));
    if let Err(error) = send_unsolicited_term(runtime, &room_actor, did, &term).await {
        warn!(error = %error, to = %did, "failed to deliver nick-rejected say");
    }
}

pub(crate) async fn send_unsolicited_term(
    runtime: &RpcRuntime,
    from_actor: &str,
    to_actor: &str,
    term: &CborValue,
) -> Result<()> {
    let mut payload = Vec::new();
    ciborium::ser::into_writer(term, &mut payload).context("encoding unsolicited term")?;
    let message = Message::new(
        from_actor,
        to_actor,
        MESSAGE_TYPE_MESSAGE,
        CONTENT_TYPE_TERM,
        &payload,
        &runtime.signing_key,
    )
    .context("building unsolicited RPC message")?;
    runtime
        .send_message_to(to_actor, &message)
        .await
        .context("sending unsolicited term")
}

pub(crate) async fn broadcast_terms(
    runtime: &RpcRuntime,
    from_actor: &str,
    presences: &[PresenceRecord],
    terms: &[CborValue],
) {
    for presence in presences {
        for term in terms {
            if let Err(error) =
                send_unsolicited_term(runtime, from_actor, &presence.did, term).await
            {
                warn!(error = %error, to = %presence.did, "room event delivery failed");
            }
        }
    }
}

/// Broadcast a room-local `:say`/`:emote` to every occupant. This is the
/// ordinary ma-room behaviour for a room that is not IRC-connected.
async fn broadcast_room_speech(
    runtime: &RpcRuntime,
    root: &Arc<tokio::sync::Mutex<RootActor>>,
    room_fragment: &str,
    did: &str,
    text: &str,
    emote: bool,
) -> Result<()> {
    let (from_actor, terms, presence) = {
        let mut guard = root.lock().await;
        let room = guard
            .entity_mut(room_fragment)
            .ok_or_else(|| anyhow!("entity not found"))?;
        let record = room
            .presence
            .get(did)
            .cloned()
            .ok_or_else(|| anyhow!("sender is not in the room"))?;
        let from_actor = room_actor_url(&runtime.runtime_did, room_fragment);
        let ctx = child_ctx_for_presence(&from_actor, &record, None);
        let verb = if emote { ":emote" } else { ":say" };
        (
            from_actor,
            vec![event_term(verb, ctx, Some(text))],
            room.presence.values().cloned().collect::<Vec<_>>(),
        )
    };
    broadcast_terms(runtime, &from_actor, &presence, &terms).await;
    Ok(())
}

fn runtime_ctx(runtime: &RpcRuntime, root: &RootActor) -> Result<CborValue> {
    let entrance = root
        .start_room_url()
        .ok_or_else(|| anyhow!("root has no valid start room configured"))?;
    Ok(ctx_map(vec![
        ("runtime", ctext(&runtime.runtime_did)),
        ("root", ctext(&format!("{}#root", runtime.runtime_did))),
        ("rev", cuint(root.root_rev())),
        ("entrance", ctext(&entrance)),
    ]))
}

async fn send_term(
    runtime: &RpcRuntime,
    from_actor: &str,
    to_actor: &str,
    term_value: &CborValue,
) -> Result<String> {
    let payload = encode_cbor(term_value)?;
    let message = Message::new(
        from_actor,
        to_actor,
        MESSAGE_TYPE_MESSAGE,
        CONTENT_TYPE_TERM,
        &payload,
        &runtime.signing_key,
    )
    .context("building protocol message")?;
    let id = message.id.clone();
    runtime
        .send_message_to(to_actor, &message)
        .await
        .context("sending protocol message")?;
    Ok(id)
}

async fn send_term_with_reply(
    runtime: &RpcRuntime,
    from_actor: &str,
    to_actor: &str,
    term_value: &CborValue,
    wait: std::time::Duration,
) -> Result<Message> {
    let payload = encode_cbor(term_value)?;
    let message = Message::new(
        from_actor,
        to_actor,
        MESSAGE_TYPE_MESSAGE,
        CONTENT_TYPE_TERM,
        &payload,
        &runtime.signing_key,
    )
    .context("building request message")?;
    let id = message.id.clone();
    let (sender, receiver) = oneshot::channel();
    runtime
        .pending_replies
        .lock()
        .await
        .insert(id.clone(), sender);
    if let Err(error) = runtime.send_message_to(to_actor, &message).await {
        runtime.pending_replies.lock().await.remove(&id);
        return Err(error).context("sending request message");
    }
    match tokio::time::timeout(wait, receiver).await {
        Ok(Ok(reply)) => Ok(reply),
        Ok(Err(_)) => {
            runtime.pending_replies.lock().await.remove(&id);
            Err(anyhow!("reply channel closed"))
        }
        Err(_) => {
            runtime.pending_replies.lock().await.remove(&id);
            Err(anyhow!("timed out waiting for reply"))
        }
    }
}

fn verifier(runtime: &RpcRuntime) -> Verifier {
    Verifier::new(
        runtime.signing_key.clone(),
        runtime.resolver.clone(),
        runtime.runtime_did.clone(),
    )
}

struct ParsedIntent {
    issuer: String,
    did: String,
    source: Option<String>,
    passage: String,
    traverse_id: String,
    presence_rev: Option<u64>,
    payload: CborValue,
}

fn parse_intent(issuer: String, payload: CborValue) -> Result<ParsedIntent> {
    require_statement(&payload, "intent", "traverse")?;
    let did = text_field(&payload, "did")
        .ok_or_else(|| anyhow!("intent is missing did"))?
        .to_string();
    if issuer != did {
        return Err(anyhow!(
            "intent issuer '{issuer}' does not equal did '{did}'"
        ));
    }
    require_unexpired(&payload)?;
    let passage = text_field(&payload, "passage")
        .ok_or_else(|| anyhow!("intent is missing passage"))?
        .to_string();
    let traverse_id = text_field(&payload, "traverseId")
        .ok_or_else(|| anyhow!("intent is missing traverseId"))?
        .to_string();
    Ok(ParsedIntent {
        issuer,
        did,
        source: text_field(&payload, "source").map(str::to_string),
        passage,
        traverse_id,
        presence_rev: u64_field(&payload, "presenceRev"),
        payload,
    })
}

async fn verify_intent_bytes(runtime: &RpcRuntime, bytes: &[u8]) -> Result<ParsedIntent> {
    let (issuer, payload) = verifier(runtime).verify_any(bytes).await?;
    parse_intent(issuer, payload)
}

fn child_identity(child: &CborValue) -> Option<String> {
    text_field(child, "actor")
        .or_else(|| text_field(child, "did"))
        .map(str::to_string)
}

fn child_rev(child: &CborValue) -> Option<u64> {
    u64_field(child, "rev")
}

fn stored_child_ctx(
    runtime: &RpcRuntime,
    room_fragment: &str,
    record: &PresenceRecord,
) -> CborValue {
    let room_url = room_actor_url(&runtime.runtime_did, room_fragment);
    child_ctx_for_presence(&room_url, record, None)
}

async fn handle_room_leave_bytes(
    runtime: &RpcRuntime,
    root: &Arc<tokio::sync::Mutex<RootActor>>,
    room_fragment: &str,
    sender: &str,
    bytes: &[u8],
) -> Result<Vec<u8>> {
    let (issuer, payload) = verifier(runtime).verify_any(bytes).await?;
    if text_field(&payload, "intent") == Some("traverse") {
        return source_room_leave_intent(
            runtime,
            root,
            room_fragment,
            sender,
            issuer,
            payload,
            bytes,
        )
        .await;
    }
    if map_get(&payload, "destination").is_some() {
        return source_room_leave_approval(runtime, root, room_fragment, sender, issuer, payload)
            .await;
    }
    error_tuple("unrecognised :leave statement")
}

async fn source_room_leave_intent(
    runtime: &RpcRuntime,
    root: &Arc<tokio::sync::Mutex<RootActor>>,
    room_fragment: &str,
    sender: &str,
    issuer: String,
    payload: CborValue,
    intent_bytes: &[u8],
) -> Result<Vec<u8>> {
    let intent = parse_intent(issuer, payload)?;
    if intent.did != sender {
        return error_tuple("intent did does not match msg.from");
    }
    let room_url = room_actor_url(&runtime.runtime_did, room_fragment);
    if intent.source.as_deref() != Some(room_url.as_str()) {
        return error_tuple("intent source does not name this room");
    }
    if !is_full_did_url(&intent.passage) {
        return error_tuple("intent passage must be a full DID-URL");
    }

    let (room_url_check, child_ctx, passage_url) = {
        let guard = root.lock().await;
        let Some(room) = guard.room_snapshot(room_fragment) else {
            return error_tuple("entity not found");
        };
        if !room.has_passage_exit_for(&intent.passage) {
            return error_tuple("passage is not registered in this room's exits");
        }
        let Some(record) = room
            .presence
            .iter()
            .find(|presence| presence.did == intent.did)
        else {
            return error_tuple("traveller is not present in this room");
        };
        if let Some(presence_rev) = intent.presence_rev {
            if presence_rev != record.rev {
                return error_tuple("stale presence revision");
            }
        }
        let room_url = room_actor_url(&runtime.runtime_did, room_fragment);
        let child = child_ctx_for_presence(&room_url, record, None);
        (room_url, child, intent.passage.clone())
    };

    let attestation_fields = ctx_map(vec![
        ("location", ctext(&room_url_check)),
        ("checkedAt", cuint(now_secs())),
        ("child", child_ctx),
        ("intent", cbytes(intent_bytes)),
    ]);
    let attestation = sign_statement(&runtime.signing_key, &room_url_check, &attestation_fields)?;
    let term_value = term(":traverse", vec![cbytes(&attestation)]);
    if let Err(error) = send_term(runtime, &room_url_check, &passage_url, &term_value).await {
        return error_tuple(format!("failed to forward attestation to passage: {error}"));
    }
    ok_tuple(ctext("accepted"))
}

async fn source_room_leave_approval(
    runtime: &RpcRuntime,
    root: &Arc<tokio::sync::Mutex<RootActor>>,
    room_fragment: &str,
    sender: &str,
    issuer: String,
    payload: CborValue,
) -> Result<Vec<u8>> {
    if issuer != sender {
        return error_tuple("approval issuer does not match msg.from");
    }
    let room_url = room_actor_url(&runtime.runtime_did, room_fragment);
    let destination = text_field(&payload, "destination")
        .ok_or_else(|| anyhow!("approval is missing destination"))?;
    if !is_full_did_url(destination) {
        return error_tuple("approval destination must be a full room DID-URL");
    }
    if require_unexpired(&payload).is_err() {
        return error_tuple("approval has expired");
    }
    if payload_has_field(&payload, "user") {
        return error_tuple("house-vouched removal is not supported by this runtime");
    }
    let Some(attestation_bytes) = bytes_field(&payload, "attestation") else {
        return error_tuple("approval is missing its attestation proof");
    };
    let (att_issuer, att_payload) = verifier(runtime).verify_local(attestation_bytes)?;
    if att_issuer != room_url {
        return error_tuple("attestation issuer does not match this room");
    }
    if text_field(&att_payload, "location") != Some(room_url.as_str()) {
        return error_tuple("attestation location does not match this room");
    }
    require_fresh_timestamp(&att_payload, "checkedAt")?;
    let Some(intent_bytes) = bytes_field(&att_payload, "intent") else {
        return error_tuple("attestation is missing embedded intent");
    };
    let intent = verify_intent_bytes(runtime, intent_bytes).await?;
    if intent.source.as_deref() != Some(room_url.as_str()) {
        return error_tuple("attested intent source does not name this room");
    }
    if intent.passage != sender {
        return error_tuple("attested intent passage does not match msg.from");
    }
    let Some(child) = map_field(&att_payload, "child") else {
        return error_tuple("attestation is missing child ctx");
    };
    if child_identity(child).as_deref() != Some(intent.did.as_str()) {
        return error_tuple("attested child does not belong to the intent traveller");
    }

    let mut guard = root.lock().await;
    let Some(room) = guard.entity_mut(room_fragment) else {
        return error_tuple("entity not found");
    };
    if !room.has_passage_exit(sender) {
        return error_tuple("passage is not registered in this room's exits");
    }
    if let Some(att_rev) = child_rev(child) {
        if let Some(current) = room.presence.get(&intent.did) {
            if current.rev != att_rev {
                return error_tuple("stale attestation revision; traveller not removed");
            }
        }
    }
    room.leave(&intent.did);
    room.unregister_irc_mirror(&intent.did);
    let traveller = intent.did.clone();
    drop(guard);
    let bridge = runtime.irc_bridges.lock().await.get(room_fragment).cloned();
    if let Some(sender) = bridge {
        let _ = sender
            .send(BridgeMessage::LeaveActor { did: traveller })
            .await;
    }
    encode_cbor(&ctext(":ok"))
}

fn payload_has_field(payload: &CborValue, key: &str) -> bool {
    map_get(payload, key).is_some()
}

trait RoomSnapshotExt {
    fn has_passage_exit_for(&self, passage_url: &str) -> bool;
}

impl RoomSnapshotExt for RoomSnapshot {
    fn has_passage_exit_for(&self, passage_url: &str) -> bool {
        self.exits
            .iter()
            .any(|exit| exit.passage_url == passage_url)
    }
}

async fn handle_room_passage_enter(
    runtime: &RpcRuntime,
    root: &Arc<tokio::sync::Mutex<RootActor>>,
    room_fragment: &str,
    sender: &str,
    approval_bytes: &[u8],
    _redirect: Option<&CborValue>,
    _reply_to: &str,
) -> Result<Vec<u8>> {
    let room_url = room_actor_url(&runtime.runtime_did, room_fragment);
    let (approval_issuer, approval) = verifier(runtime).verify_any(approval_bytes).await?;
    if approval_issuer != sender || !is_full_did_url(sender) {
        return error_tuple("approval does not come from a passage");
    }
    if require_unexpired(&approval).is_err() {
        return error_tuple("approval has expired");
    }
    let destination = text_field(&approval, "destination")
        .ok_or_else(|| anyhow!("approval is missing destination"))?;
    if destination != room_url {
        return error_tuple("approval names another destination");
    }
    let nonce = text_field(&approval, "nonce").map(str::to_string);
    let has_att = map_get(&approval, "attestation").is_some();
    let has_user = map_get(&approval, "user").is_some();
    if has_att == has_user {
        return error_tuple("approval must carry exactly one of attestation or user");
    }

    let (proof_child, source_location) = if has_att {
        let attestation_bytes = bytes_field(&approval, "attestation")
            .ok_or_else(|| anyhow!("approval attestation is not bytes"))?;
        let (att_issuer, att_payload) = verifier(runtime).verify_any(attestation_bytes).await?;
        require_fresh_timestamp(&att_payload, "checkedAt")?;
        let location = text_field(&att_payload, "location")
            .ok_or_else(|| anyhow!("attestation is missing location"))?
            .to_string();
        if !is_full_did_url(&location) || att_issuer != location {
            return error_tuple("attestation issuer and location must match the source room");
        }
        let intent_bytes = bytes_field(&att_payload, "intent")
            .ok_or_else(|| anyhow!("attestation is missing intent"))?;
        let intent = verify_intent_bytes(runtime, intent_bytes).await?;
        if intent.passage != sender {
            return error_tuple("attestation intent passage does not match msg.from");
        }
        if intent.source.as_deref() != Some(location.as_str()) {
            return error_tuple("attestation intent source does not match location");
        }
        let Some(child) = map_field(&att_payload, "child") else {
            return error_tuple("attestation is missing child ctx");
        };
        if child_identity(child).as_deref() != Some(intent.did.as_str()) {
            return error_tuple("attested child does not belong to traveller");
        }
        (child.clone(), location)
    } else {
        let user_bytes =
            bytes_field(&approval, "user").ok_or_else(|| anyhow!("approval user is not bytes"))?;
        let (house_issuer, user_payload) = verifier(runtime).verify_any(user_bytes).await?;
        if !is_full_did_url(&house_issuer) {
            return error_tuple("user ctx issuer must be a house DID-URL");
        }
        require_unexpired(&user_payload)?;
        require_fresh_timestamp(&user_payload, "checkedAt")?;
        let location = text_field(&user_payload, "location")
            .ok_or_else(|| anyhow!("user ctx is missing location"))?
            .to_string();
        if !is_full_did_url(&location) {
            return error_tuple("user ctx location must be a full room DID-URL");
        }
        let intent_bytes = bytes_field(&user_payload, "intent")
            .ok_or_else(|| anyhow!("user ctx is missing intent"))?;
        let intent = verify_intent_bytes(runtime, intent_bytes).await?;
        if intent.passage != sender {
            return error_tuple("user ctx intent passage does not match msg.from");
        }
        let subject = text_field(&user_payload, "subject")
            .ok_or_else(|| anyhow!("user ctx is missing subject"))?;
        if subject != intent.did {
            return error_tuple("user ctx subject does not match traveller");
        }
        let Some(child) = map_field(&user_payload, "child") else {
            return error_tuple("user ctx is missing child ctx");
        };
        if child_identity(child).as_deref() != Some(intent.did.as_str()) {
            return error_tuple("user ctx child does not belong to traveller");
        }
        (child.clone(), location)
    };
    let _ = source_location;

    // Re-extract the intent to obtain the traveller and presentation hints.
    let (_traveller, intent_payload) =
        extract_intent_from_proof(runtime, &approval, has_att).await?;
    let id_key = format!(
        "{}|{}|{}",
        intent_payload.issuer, intent_payload.did, intent_payload.traverse_id
    );

    let mut guard = root.lock().await;
    let Some(room) = guard.entity_mut(room_fragment) else {
        return error_tuple("entity not found");
    };
    if room.is_locked() {
        return error_tuple("room is locked");
    }
    if !room.policy.can_enter(&intent_payload.did)
        && room.owner() != Some(intent_payload.did.as_str())
    {
        return error_tuple("entry denied by room policy");
    }
    if let Some(existing) = room.traversal_commits.get(&id_key).cloned() {
        let ctx = stored_child_ctx(runtime, room_fragment, &existing);
        let commit = sign_commit(runtime, &room_url, approval_bytes, &ctx, true, None)?;
        return ok_tuple(cbytes(&commit));
    }
    if let Some(nonce) = &nonce {
        if room.consumed_nonces.contains(nonce) {
            return error_tuple("approval nonce has already been consumed");
        }
    }

    let mut record = PresenceRecord::h00man(
        &intent_payload.did,
        text_field(&intent_payload.payload, "nick")
            .or_else(|| text_field(&intent_payload.payload, "name"))
            .unwrap_or(""),
        1,
    );
    if let Some(kind) = text_field(&proof_child, "kind") {
        record.kind = kind.to_string();
    }
    if let Some(protocol) = text_field(&proof_child, "protocol") {
        record.protocol = protocol.to_string();
    }
    for field in ["name", "nick", "description"] {
        if let Some(value) = text_field(&proof_child, field) {
            match field {
                "name" => record.name = value.to_string(),
                "nick" => {
                    record.nick = value.to_string();
                    record.ctx = value.to_string();
                }
                "description" => record.description = value.to_string(),
                _ => {}
            }
        }
    }
    if let Some(nick) = text_field(&intent_payload.payload, "nick") {
        record.nick = nick.to_string();
        record.ctx = nick.to_string();
    }
    if let Some(visible) = text_field(&proof_child, "visible") {
        record.visible = visible != "false";
    }
    let record = room.commit_child(record);
    let ctx = stored_child_ctx(runtime, room_fragment, &record);
    let commit = sign_commit(runtime, &room_url, approval_bytes, &ctx, false, None)?;
    room.traversal_commits.insert(id_key, record);
    if let Some(nonce) = nonce {
        room.consumed_nonces.insert(nonce);
    }
    ok_tuple(cbytes(&commit))
}

fn sign_commit(
    runtime: &RpcRuntime,
    room_url: &str,
    approval_bytes: &[u8],
    ctx: &CborValue,
    repeat: bool,
    redirect: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let mut fields = vec![
        ("commit", ctext("traverse")),
        ("approval", cbytes(approval_bytes)),
        ("ctx", ctx.clone()),
        ("committedAt", cuint(now_secs())),
    ];
    if repeat {
        fields.push(("repeat", cbool(true)));
    }
    if let Some(redirect) = redirect {
        fields.push(("redirect", cbytes(redirect)));
    }
    sign_statement(&runtime.signing_key, room_url, &ctx_map(fields))
}

async fn extract_intent_from_proof(
    runtime: &RpcRuntime,
    approval: &CborValue,
    has_att: bool,
) -> Result<(String, ParsedIntent)> {
    let proof_bytes = if has_att {
        bytes_field(approval, "attestation").ok_or_else(|| anyhow!("missing attestation"))?
    } else {
        bytes_field(approval, "user").ok_or_else(|| anyhow!("missing user ctx"))?
    };
    let (_issuer, proof_payload) = verifier(runtime).verify_any(proof_bytes).await?;
    let intent_bytes =
        bytes_field(&proof_payload, "intent").ok_or_else(|| anyhow!("proof is missing intent"))?;
    let intent = verify_intent_bytes(runtime, intent_bytes).await?;
    Ok((intent.did.clone(), intent))
}

async fn handle_passage_message(
    runtime: &RpcRuntime,
    root: &Arc<tokio::sync::Mutex<RootActor>>,
    passage_fragment: &str,
    sender: &str,
    message_id: &str,
    verb: &str,
    raw_args: &[CborValue],
) -> Result<()> {
    let passage_url = room_actor_url(&runtime.runtime_did, passage_fragment);
    let payload = match verb {
        ":ends?" => {
            let guard = root.lock().await;
            let Some(passage) = guard.find_passage(passage_fragment) else {
                return send_reply(
                    runtime,
                    &passage_url,
                    sender,
                    message_id,
                    &error_tuple("passage not found")?,
                )
                .await;
            };
            let endpoints = passage
                .endpoints
                .iter()
                .map(|endpoint| ctext(endpoint))
                .collect::<Vec<_>>();
            ok_tuple(CborValue::Array(endpoints))?
        }
        ":endpoint" => {
            let room = raw_text(raw_args, 0).unwrap_or_default();
            let remove = raw_text(raw_args, 1) == Some("remove");
            if room.is_empty() || room != sender {
                error_tuple(":endpoint caller must equal the room DID-URL")?
            } else {
                let mut guard = root.lock().await;
                let Some(passage) = guard.passage_mut(passage_fragment) else {
                    return send_reply(
                        runtime,
                        &passage_url,
                        sender,
                        message_id,
                        &error_tuple("passage not found")?,
                    )
                    .await;
                };
                if remove {
                    passage.remove_endpoint(room);
                } else {
                    passage.add_endpoint(room);
                }
                encode_cbor(&ctext(":ok"))?
            }
        }
        ":locked?" => {
            let guard = root.lock().await;
            let locked = guard
                .find_passage(passage_fragment)
                .map(|passage| passage.is_locked())
                .unwrap_or(false);
            ok_tuple(ctext(if locked { "true" } else { "false" }))?
        }
        ":lock" => {
            let secret = raw_text(raw_args, 0).map(str::to_string);
            let mut guard = root.lock().await;
            let allowed = guard.find_passage(passage_fragment).is_some_and(|passage| {
                passage.owner.as_deref() == Some(sender)
                    || passage.endpoints.iter().any(|endpoint| endpoint == sender)
            });
            if !allowed {
                error_tuple("only the owner or an endpoint room may lock the passage")?
            } else if let Some(passage) = guard.passage_mut(passage_fragment) {
                if let Some(secret) = secret {
                    if !secret.is_empty() {
                        passage.lock_secret = secret;
                    }
                } else if passage.lock_secret.is_empty() {
                    passage.lock_secret = nanoid::nanoid!(12);
                }
                encode_cbor(&ctext(":ok"))?
            } else {
                error_tuple("passage not found")?
            }
        }
        ":unlock" => {
            let secret = raw_text(raw_args, 0).unwrap_or_default();
            let mut guard = root.lock().await;
            if let Some(passage) = guard.passage_mut(passage_fragment) {
                if secret == passage.lock_secret || secret.is_empty() && !passage.is_locked() {
                    passage.lock_secret.clear();
                    encode_cbor(&ctext(":ok"))?
                } else {
                    error_tuple("wrong unlock secret")?
                }
            } else {
                error_tuple("passage not found")?
            }
        }
        ":message" => {
            let slot = raw_text(raw_args, 0).unwrap_or_default().to_string();
            let text = raw_text(raw_args, 1).unwrap_or_default().to_string();
            const SLOTS: &[&str] = &["leave", "oleave", "arrive", "oarrive", "nogo", "onogo"];
            let mut guard = root.lock().await;
            let allowed = guard.find_passage(passage_fragment).is_some_and(|passage| {
                passage.owner.as_deref() == Some(sender)
                    || passage.endpoints.iter().any(|endpoint| endpoint == sender)
            });
            if !allowed || !SLOTS.contains(&slot.as_str()) {
                error_tuple("unknown slot or caller not allowed")?
            } else if let Some(passage) = guard.passage_mut(passage_fragment) {
                passage.texts.insert(slot, text);
                encode_cbor(&ctext(":ok"))?
            } else {
                error_tuple("passage not found")?
            }
        }
        ":kind?" => ok_tuple(ctext("/ma/passage/0.0.1"))?,
        ":name?" | ":nick?" | ":description?" | ":look" | ":about" => {
            let guard = root.lock().await;
            let Some(passage) = guard.find_passage(passage_fragment) else {
                return send_reply(
                    runtime,
                    &passage_url,
                    sender,
                    message_id,
                    &error_tuple("passage not found")?,
                )
                .await;
            };
            let text = match verb {
                ":name?" | ":nick?" => passage
                    .texts
                    .get("name")
                    .cloned()
                    .unwrap_or_else(|| passage.fragment.clone()),
                ":description?" | ":look" | ":about" => format!(
                    "A passage between {} endpoints ({}).",
                    passage.endpoints.len(),
                    if passage.is_locked() {
                        "locked"
                    } else {
                        "unlocked"
                    }
                ),
                _ => String::new(),
            };
            ok_tuple(ctext(&text))?
        }
        ":fill" => {
            let Some(CborValue::Bytes(request_bytes)) = raw_args.first() else {
                return send_reply(
                    runtime,
                    &passage_url,
                    sender,
                    message_id,
                    &error_tuple(":fill on a passage requires a signed fill-request")?,
                )
                .await;
            };
            let verified = verifier(runtime).verify_any(request_bytes).await;
            match verified {
                Ok((request_issuer, request_payload))
                    if text_field(&request_payload, "fill") == Some("passage")
                        && text_field(&request_payload, "passage")
                            == Some(passage_url.as_str())
                        && require_unexpired(&request_payload).is_ok() =>
                {
                    let (allowed, endpoints) = {
                        let guard = root.lock().await;
                        match guard.find_passage(passage_fragment) {
                            Some(passage) => (
                                passage.owner.as_deref() == Some(request_issuer.as_str())
                                    || passage
                                        .initial_endpoints
                                        .iter()
                                        .any(|endpoint| endpoint == &request_issuer),
                                passage.endpoints.clone(),
                            ),
                            None => (false, Vec::new()),
                        }
                    };
                    if !allowed {
                        error_tuple("only the owner or an initial endpoint may fill the passage")?
                    } else {
                        let broadcast_fields = ctx_map(vec![
                            ("fill", ctext("passage")),
                            ("passage", ctext(&passage_url)),
                            ("request", cbytes(request_bytes)),
                            ("checkedAt", cuint(now_secs())),
                            ("expiresAt", cuint(now_secs() + 60)),
                        ]);
                        let broadcast =
                            sign_statement(&runtime.signing_key, &passage_url, &broadcast_fields)?;
                        root.lock().await.remove_passage(passage_fragment);
                        let notice = term(":fill", vec![cbytes(&broadcast)]);
                        for endpoint in endpoints {
                            if endpoint != passage_url {
                                let _ = send_term(runtime, &passage_url, &endpoint, &notice).await;
                            }
                        }
                        encode_cbor(&ctext(":ok"))?
                    }
                }
                _ => error_tuple("invalid fill-request")?,
            }
        }
        ":traversal?" => error_tuple("none")?,
        ":resume" => error_tuple("no traversal record")?,
        ":traverse" => {
            let Some(CborValue::Bytes(statement)) = raw_args.first() else {
                return send_reply(
                    runtime,
                    &passage_url,
                    sender,
                    message_id,
                    &error_tuple(":traverse requires a COSE statement")?,
                )
                .await;
            };
            match start_passage_traverse(runtime, root, passage_fragment, sender, statement).await {
                Ok(()) => encode_cbor(&ctext(":ok"))?,
                Err(error) => error_tuple(error.to_string())?,
            }
        }
        _ => error_tuple(format!("unknown passage command '{verb}'"))?,
    };
    send_reply(runtime, &passage_url, sender, message_id, &payload).await
}

async fn start_passage_traverse(
    runtime: &RpcRuntime,
    root: &Arc<tokio::sync::Mutex<RootActor>>,
    passage_fragment: &str,
    sender: &str,
    statement: &[u8],
) -> Result<()> {
    let passage_url = room_actor_url(&runtime.runtime_did, passage_fragment);
    let (outer_issuer, outer_payload) = verifier(runtime).verify_any(statement).await?;
    if text_field(&outer_payload, "intent") == Some("traverse") {
        return Err(anyhow!(
            "direct traversal intent requires a house-enabled passage"
        ));
    }
    if outer_issuer != sender {
        return Err(anyhow!("traverse sender does not match statement issuer"));
    }
    require_fresh_timestamp(&outer_payload, "checkedAt")?;
    let location = text_field(&outer_payload, "location")
        .ok_or_else(|| anyhow!("attestation is missing location"))?
        .to_string();
    if outer_issuer != location {
        return Err(anyhow!("attestation issuer does not match location"));
    }
    let intent_bytes = bytes_field(&outer_payload, "intent")
        .ok_or_else(|| anyhow!("attestation is missing embedded intent"))?
        .to_vec();
    let intent = verify_intent_bytes(runtime, &intent_bytes).await?;
    if intent.passage != passage_url {
        return Err(anyhow!("intent passage does not match this passage"));
    }
    if intent.source.as_deref() != Some(location.as_str()) {
        return Err(anyhow!("intent source does not match attestation location"));
    }
    if let Some(child) = map_field(&outer_payload, "child") {
        if child_identity(child).as_deref() != Some(intent.did.as_str()) {
            return Err(anyhow!("attested child does not belong to traveller"));
        }
    } else {
        return Err(anyhow!("attestation is missing child ctx"));
    }

    let passage = {
        let guard = root.lock().await;
        guard
            .find_passage(passage_fragment)
            .cloned()
            .ok_or_else(|| anyhow!("passage not found"))?
    };
    if passage.is_locked() {
        return Err(anyhow!("passage is locked"));
    }
    if !passage
        .endpoints
        .iter()
        .any(|endpoint| endpoint == &location)
    {
        return Err(anyhow!("attestation issuer is not a known endpoint"));
    }
    let candidates = passage
        .endpoints
        .iter()
        .filter(|endpoint| **endpoint != location)
        .cloned()
        .collect::<Vec<_>>();
    if candidates.is_empty() {
        return Err(anyhow!("passage has no destination endpoint"));
    }
    let choice = stable_choice(&intent.traverse_id, candidates.len());
    let destination = candidates[choice].clone();
    let nonce = nanoid::nanoid!(16);
    let approval_fields = ctx_map(vec![
        ("destination", ctext(&destination)),
        ("checkedAt", cuint(now_secs())),
        ("expiresAt", cuint(now_secs() + APPROVAL_LIFETIME_SECS)),
        ("nonce", ctext(&nonce)),
        ("attestation", cbytes(statement)),
    ]);
    let approval = sign_statement(&runtime.signing_key, &passage_url, &approval_fields)?;

    let runtime = runtime.clone();
    let root = root.clone();
    let traveller = intent.did.clone();
    let passage_url_owned = passage_url.clone();
    let approval_for_task = approval.clone();
    let statement_for_record = statement.to_vec();
    let _ = (statement_for_record, nonce);
    tokio::spawn(async move {
        let result = route_passage_traversal(
            &runtime,
            &root,
            &passage_url_owned,
            &location,
            &destination,
            &traveller,
            &approval_for_task,
        )
        .await;
        if let Err(error) = result {
            warn!(passage = %passage_url_owned, error = %error, "passage traversal failed");
            let _ = send_term(
                &runtime,
                &passage_url_owned,
                &traveller,
                &term(":error", vec![ctext(&error.to_string())]),
            )
            .await;
        }
    });
    Ok(())
}

fn stable_choice(seed: &str, len: usize) -> usize {
    if len <= 1 {
        return 0;
    }
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in seed.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    (hash as usize) % len
}

async fn route_passage_traversal(
    runtime: &RpcRuntime,
    root: &Arc<tokio::sync::Mutex<RootActor>>,
    passage_url: &str,
    source_location: &str,
    destination: &str,
    traveller: &str,
    approval: &[u8],
) -> Result<()> {
    let enter = term(":enter", vec![cbytes(approval)]);
    let reply = send_term_with_reply(
        runtime,
        passage_url,
        destination,
        &enter,
        std::time::Duration::from_secs(15),
    )
    .await?;
    let (verb, _args, raw_args) = {
        let (_, payload) = decode_content(&reply.content).context("decoding destination reply")?;
        let cbor: CborValue = ciborium::de::from_reader(&mut &payload[..])
            .context("decoding destination reply term")?;
        parse_term(&cbor)?
    };
    if verb != ":ok" {
        let reason = raw_args
            .first()
            .and_then(|value| match value {
                CborValue::Text(text) => Some(text.clone()),
                _ => None,
            })
            .unwrap_or_else(|| "destination refused traversal".to_string());
        return Err(anyhow!(reason));
    }
    let Some(CborValue::Bytes(commit_bytes)) = raw_args.first() else {
        return Err(anyhow!("destination reply did not include a commit"));
    };
    let (commit_issuer, commit) = verifier(runtime).verify_any(commit_bytes).await?;
    if commit_issuer != destination {
        return Err(anyhow!("commit issuer does not match destination"));
    }
    require_statement(&commit, "commit", "traverse")?;
    let Some(embedded_approval) = bytes_field(&commit, "approval") else {
        return Err(anyhow!("commit is missing approval"));
    };
    if embedded_approval != approval {
        return Err(anyhow!("commit approval does not match the sent approval"));
    }
    let Some(ctx) = map_field(&commit, "ctx") else {
        return Err(anyhow!("commit is missing committed ctx"));
    };
    if text_field(ctx, "parent") != Some(destination) {
        return Err(anyhow!("commit ctx parent does not match destination"));
    }
    if child_identity(ctx).as_deref() != Some(traveller) {
        return Err(anyhow!("commit ctx actor does not match traveller"));
    }

    // Remove the traveller from the source room only after a verified commit.
    let leave = term(":leave", vec![cbytes(approval)]);
    if let Err(error) = send_term(runtime, passage_url, source_location, &leave).await {
        warn!(error = %error, source = %source_location, "failed to send source removal");
    }

    // Relay the committed ctx and commit to the traveller.
    let child = term(":child", vec![ctx.clone(), cbytes(commit_bytes)]);
    send_term(runtime, passage_url, traveller, &child).await?;

    // Optional narration: if the passage has an `arrive`/`oarrive` text,
    // narrate it to the destination room; the room broadcasts it.
    let narrate = {
        let guard = root.lock().await;
        guard
            .find_passage(
                passage_url
                    .split('#')
                    .nth(1)
                    .map(|f| format!("#{f}"))
                    .as_deref()
                    .unwrap_or_default(),
            )
            .and_then(|passage| passage.texts.get("oarrive").cloned())
    };
    if let Some(text) = narrate {
        if !bool_field(&commit, "repeat").unwrap_or(false) {
            let narrate_term = term(":narrate", vec![ctext(&text), cbytes(approval)]);
            let _ = send_term(runtime, passage_url, destination, &narrate_term).await;
            let _ = send_term(runtime, passage_url, source_location, &narrate_term).await;
        }
    }
    Ok(())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message_with_reply(reply_to: Option<&str>) -> Message {
        Message {
            id: "msg-1".to_string(),
            protocol: INBOX_PROTOCOL_ID.to_string(),
            message_type: MESSAGE_TYPE_MESSAGE.to_string(),
            from: "did:ma:runtime#concourse".to_string(),
            to: "did:ma:runtime#passage-x".to_string(),
            created_at: 1,
            exp: 0,
            content_type: CONTENT_TYPE_TERM.to_string(),
            reply_to: reply_to.map(str::to_string),
            content: Vec::new(),
            signature: Vec::new(),
        }
    }

    #[tokio::test]
    async fn unawaited_reply_is_not_dispatched() {
        let pending = tokio::sync::Mutex::new(HashMap::new());
        let routed = route_incoming(&pending, message_with_reply(Some("unknown-request"))).await;
        assert!(routed.is_none());
    }

    #[tokio::test]
    async fn awaited_reply_is_delivered_to_waiter() {
        let pending = tokio::sync::Mutex::new(HashMap::new());
        let (tx, rx) = oneshot::channel();
        pending.lock().await.insert("request-1".to_string(), tx);
        let routed = route_incoming(&pending, message_with_reply(Some("request-1"))).await;
        assert!(routed.is_none());
        let delivered = rx.await.expect("waiter receives reply");
        assert_eq!(delivered.reply_to.as_deref(), Some("request-1"));
        assert!(pending.lock().await.is_empty());
    }

    #[tokio::test]
    async fn request_without_reply_to_is_dispatched() {
        let pending = tokio::sync::Mutex::new(HashMap::new());
        let routed = route_incoming(&pending, message_with_reply(None)).await;
        assert!(routed.is_some());
    }

    #[test]
    fn raw_text_rest_joins_multi_word_values() {
        let args = vec![
            ctext("description"),
            ctext("Bahners"),
            ctext("testing"),
            ctext("channel."),
        ];
        assert_eq!(raw_text_rest(&args, 1), "Bahners testing channel.");
        assert_eq!(raw_text_rest(&args[..1], 1), "");
    }

    #[test]
    fn room_ctx_lists_admitted_children_beside_occupants() {
        let snapshot = RoomSnapshot {
            fragment: "#room-a".to_string(),
            label: "lounge".to_string(),
            name: "lounge".to_string(),
            description: String::new(),
            owner: None,
            locked: None,
            presence: vec![PresenceRecord::h00man("did:ma:alice", "Alice", 1)],
            children: vec![PresenceRecord {
                did: "did:ma:other#vadsaek".to_string(),
                ctx: "Vadsæk".to_string(),
                kind: "container".to_string(),
                protocol: "/ma/container/0.0.1".to_string(),
                name: "Vadsæk".to_string(),
                nick: "Vadsæk".to_string(),
                description: "A bag".to_string(),
                rev: 3,
                visible: true,
            }],
            exits: Vec::new(),
            rev: 4,
            irc_occupants: Vec::new(),
        };
        let ctx = room_ctx_map("did:ma:runtime", &snapshot);
        let children = map_get(&ctx, "children").expect("children map");
        let item = map_get(children, "did:ma:other#vadsaek").expect("child entry");
        assert_eq!(text_field(item, "kind"), Some("container"));
        assert_eq!(text_field(item, "parent"), Some("did:ma:runtime#room-a"));
        assert_eq!(text_field(item, "nick"), Some("Vadsæk"));
        assert_eq!(u64_field(item, "rev"), Some(3));
    }

    #[test]
    fn room_event_terms_use_the_event_envelope() {
        let ctx = ctx_map(vec![("actor", ctext("did:ma:runtime#room-x"))]);
        let event = event_term(":say", ctx, Some("hello"));
        let CborValue::Array(items) = event else {
            panic!("event term must be an array");
        };
        assert_eq!(items.len(), 4);
        assert!(matches!(&items[0], CborValue::Text(value) if value == ":event"));
        assert!(matches!(&items[1], CborValue::Text(value) if value == ":say"));
        assert!(matches!(&items[2], CborValue::Map(_)));
        assert!(matches!(&items[3], CborValue::Text(value) if value == "hello"));
    }
}
