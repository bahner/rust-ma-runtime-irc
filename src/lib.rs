pub mod acl;
pub mod bridge;
pub mod channel;
pub mod config;
pub mod did_publish;
pub mod kubo;
pub mod protocol;
pub mod root;
pub mod root_publish;
pub mod rpc_transport;
pub mod status;

#[cfg(test)]
mod tests {
    use crate::acl::{is_allowed, load_transport_acl_from_yaml};
    use crate::channel::{ChannelEntryPolicy, RoomActor, RoomExit, RoomManifest};
    use crate::config::RuntimeConfig;
    use crate::protocol::*;
    use crate::root::{RecycledEntity, RootActor, RootManifest, CONCOURSE_ROOM};
    use ma_core::{Did, SigningKey};

    #[test]
    fn root_claim_is_first_writer() {
        let mut root = RootActor::new(["did:ma:owner".to_string()]);
        assert!(root.claim("did:ma:owner").is_ok());
        assert!(root.claim("did:ma:owner").is_ok());
        assert!(root.claim("did:ma:other").is_err());
    }

    #[test]
    fn only_owners_can_create_rooms() {
        let mut root = RootActor::new(["did:ma:owner".to_string()]);
        root.set_runtime_did("did:ma:runtime");
        root.claim("did:ma:owner").expect("owner claim");

        assert!(root
            .dig_passage("did:ma:owner", CONCOURSE_ROOM, &["north", "to", "rust"])
            .is_ok());
        assert!(root
            .dig_passage("did:ma:user", CONCOURSE_ROOM, &["south", "to", "denied"])
            .is_err());
    }

    #[test]
    fn deny_wins_in_entry_policy() {
        let mut policy = ChannelEntryPolicy::closed();
        policy.allow_did("did:ma:alice");
        policy.deny_did("did:ma:alice");

        assert!(!policy.can_enter("did:ma:alice"));
    }

    #[test]
    fn closed_policy_requires_allowlist() {
        let mut policy = ChannelEntryPolicy::closed();
        assert!(!policy.can_enter("did:ma:alice"));
        policy.allow_did("did:ma:alice");
        assert!(policy.can_enter("did:ma:alice"));
    }

    #[test]
    fn transport_acl_uses_ma_core_semantics() {
        let yaml = r#"
acl:
  "*": [rpc]
  "did:ma:blocked": null
"#;
        let acl = load_transport_acl_from_yaml(yaml).expect("acl parse");
        assert!(is_allowed(&acl, "did:ma:anyone", "rpc"));
        assert!(!is_allowed(&acl, "did:ma:blocked", "rpc"));
    }

    #[test]
    fn runtime_config_defaults_use_irc_slug_and_status_port() {
        let cfg = RuntimeConfig::default();
        assert_eq!(cfg.slug, "irc");
        assert_eq!(cfg.status_bind, "127.0.0.1:5667");
        assert_eq!(cfg.kubo_rpc_url, "http://127.0.0.1:5001");
    }

    #[test]
    fn runtime_config_reads_irc_settings_from_ma_core_extras() {
        let core = ma_core::config::Config::from_yaml_str(
            r#"
slug: irc
status_bind: 127.0.0.1:6000
owners: [did:ma:owner]
acl_file: transport.acl.yaml
"#,
        )
        .expect("ma-core config");

        let cfg = RuntimeConfig::from_core(&core).expect("IRC config");
        assert_eq!(cfg.status_bind, "127.0.0.1:6000");
        assert_eq!(cfg.owners, ["did:ma:owner"]);
        assert_eq!(
            cfg.acl_file.as_deref(),
            Some(std::path::Path::new("transport.acl.yaml"))
        );
    }

    #[test]
    fn root_has_default_concourse_room() {
        let root = RootActor::new(["did:ma:owner".to_string()]);
        assert!(root.entities().any(|name| name == CONCOURSE_ROOM));
    }

    #[test]
    fn root_manifest_persists_rooms_exits_and_props_only() {
        let mut root = RootActor::new(["did:ma:owner".to_string()]);
        root.set_runtime_did("did:ma:runtime");
        root.claim("did:ma:owner").expect("owner claim");
        root.dig_passage("did:ma:owner", CONCOURSE_ROOM, &["north", "to", "hub"])
            .expect("dig room");
        root.room_command("did:ma:owner", "hub", ":prop description main hub")
            .expect("set description");
        root.enter_entity("did:ma:owner", "hub", "{}")
            .expect("enter room");
        {
            let hub = root.entity_mut("hub").expect("dug room");
            let irc = hub.irc_config_mut();
            irc.server = "irc://127.0.0.1:6667".to_string();
            irc.channel = "#bar".to_string();
        }

        let manifest = root.to_manifest();
        let json = serde_json::to_string(&manifest).expect("serialise manifest");
        let decoded: RootManifest = serde_json::from_str(&json).expect("deserialise manifest");
        let mut restored = RootActor::from_manifest(decoded, ["did:ma:owner".to_string()]);

        assert!(restored.has_room(CONCOURSE_ROOM));

        let hub_fragment = {
            let hub = restored
                .entity_mut("hub")
                .expect("dug room restored by label");
            assert_eq!(hub.description(), "main hub");
            assert!(hub.presence.is_empty(), "presence must stay in memory only");
            let irc = hub.irc.as_ref().expect("irc binding restored");
            assert_eq!(irc.server, "irc://127.0.0.1:6667");
            assert_eq!(irc.channel, "#bar");
            hub.fragment.clone()
        };

        let concourse = restored
            .entity_mut(CONCOURSE_ROOM)
            .expect("concourse restored");
        assert!(
            concourse
                .exits
                .iter()
                .any(|exit| exit.target == hub_fragment),
            "concourse -> hub exit restored"
        );
    }

    #[test]
    fn room_children_survive_manifest_roundtrip_and_fill_look_snapshot() {
        let owner = "did:ma:owner";
        let mut root = RootActor::new([owner.to_string()]);
        root.set_runtime_did("did:ma:runtime");
        root.concourse_command(owner, "dig north to lounge")
            .expect("dig lounge");
        root.enter_entity(owner, "lounge", "{}")
            .expect("enter lounge");
        {
            let lounge = root.entity_mut("lounge").expect("lounge");
            lounge
                .can_drop(owner)
                .expect("owner present, room has room");
            lounge
                .admit_child(crate::channel::PresenceRecord {
                    did: "did:ma:other#vadsaek".to_string(),
                    ctx: "Vadsæk".to_string(),
                    kind: "container".to_string(),
                    protocol: "/ma/container/0.0.1".to_string(),
                    name: "Vadsæk".to_string(),
                    nick: "Vadsæk".to_string(),
                    description: "An old blue bag".to_string(),
                    rev: 7,
                    visible: true,
                })
                .expect("admit dropped container");
        }

        let snapshot = root.room_snapshot("lounge").expect("lounge snapshot");
        assert_eq!(snapshot.children.len(), 1);
        assert_eq!(snapshot.children[0].did, "did:ma:other#vadsaek");

        let manifest = root.to_manifest();
        let json = serde_json::to_string(&manifest).expect("serialise manifest");
        let decoded: RootManifest = serde_json::from_str(&json).expect("deserialise manifest");
        let restored = RootActor::from_manifest(decoded, [owner.to_string()]);
        let restored_snapshot = restored
            .room_snapshot("lounge")
            .expect("restored lounge snapshot");
        assert_eq!(restored_snapshot.children.len(), 1);
        assert_eq!(restored_snapshot.children[0].nick, "Vadsæk");
        assert_eq!(restored_snapshot.children[0].rev, 7);
    }

    #[test]
    fn auto_connect_room_restores_as_active_and_disconnect_clears_it() {
        let owner = "did:ma:owner";
        let mut root = RootActor::new([owner.to_string()]);
        root.set_runtime_did("did:ma:runtime");
        root.concourse_command(owner, "dig north to lounge")
            .expect("dig lounge");
        root.room_command(owner, "lounge", ":irc-server irc://127.0.0.1:6667")
            .expect("set server");
        root.room_command(owner, "lounge", ":irc-channel #chan")
            .expect("set channel");
        root.room_command(owner, "lounge", ":irc-connect")
            .expect("connect");

        let manifest = root.to_manifest();
        let mut restored = RootActor::from_manifest(manifest, [owner.to_string()]);
        let lounge = restored.entity_mut("lounge").expect("restored lounge");
        assert!(lounge.irc_active);
        assert!(lounge.irc.as_ref().expect("restored binding").auto_connect);

        root.room_command(owner, "lounge", ":irc-disconnect")
            .expect("disconnect");
        let manifest = root.to_manifest();
        let mut restored = RootActor::from_manifest(manifest, [owner.to_string()]);
        let lounge = restored.entity_mut("lounge").expect("restored lounge");
        assert!(!lounge.irc_active);
        assert!(!lounge.irc.as_ref().expect("restored binding").auto_connect);
    }

    #[test]
    fn dig_passage_rejects_malformed_targets() {
        let owner = "did:ma:owner";
        let mut root = RootActor::new([owner.to_string()]);
        root.set_runtime_did("did:ma:runtime");
        assert!(root
            .dig_passage(owner, CONCOURSE_ROOM, &["portal", "to"])
            .is_err());
        assert!(root
            .dig_passage(
                owner,
                CONCOURSE_ROOM,
                &["portal", "to", "did:ma:other#room-a#concourse"]
            )
            .is_err());
    }

    #[test]
    fn concourse_command_digs_and_lists_exits() {
        let mut root = RootActor::new(["did:ma:owner".to_string()]);
        root.set_runtime_did("did:ma:runtime");
        let dug = root
            .concourse_command("did:ma:owner", "dig north to bahner")
            .expect("dig from concourse");
        assert!(dug.contains("dug passage"));

        let exits = root
            .concourse_command("did:ma:owner", "exits")
            .expect("list exits");
        assert!(exits.contains("north -> did:ma:runtime#passage-"));

        let filled = root
            .concourse_command("did:ma:owner", "fill north")
            .expect("fill exit");
        assert!(filled.contains("filled north"));
        let exits = root
            .concourse_command("did:ma:owner", "exits")
            .expect("list exits after fill");
        assert_eq!(exits, "(no exits)");
    }

    #[test]
    fn dig_passage_reuses_an_existing_room_without_recreating_it() {
        let owner = "did:ma:owner";
        let mut root = RootActor::new([owner.to_string()]);
        root.set_runtime_did("did:ma:runtime");
        root.dig_passage(owner, CONCOURSE_ROOM, &["north", "to", "lounge"])
            .expect("owner creates room");
        let before = root.entities().count();

        root.dig_passage(owner, CONCOURSE_ROOM, &["east", "to", "lounge"])
            .expect("second dig to existing room");
        assert_eq!(root.entities().count(), before);
        assert_eq!(root.room_snapshot("lounge").expect("lounge").exits.len(), 2);
    }

    #[test]
    fn dig_to_links_an_external_room() {
        let owner = "did:ma:owner";
        let mut root = RootActor::new([owner.to_string()]);
        root.set_runtime_did("did:ma:runtime");

        let outcome = root
            .dig_passage(
                owner,
                CONCOURSE_ROOM,
                &["portal", "to", "did:ma:other#room-x"],
            )
            .expect("owner digs to external room");
        assert_eq!(outcome.direction, "portal");
        assert_eq!(outcome.destination_url, "did:ma:other#room-x");

        // The concourse exit points at the foreign DID-URL and no local room
        // was created for the target.
        let concourse = root
            .room_snapshot(CONCOURSE_ROOM)
            .expect("concourse snapshot");
        let exit = concourse
            .exits
            .iter()
            .find(|exit| exit.name == "portal")
            .expect("concourse exit for portal");
        assert_eq!(exit.target, "did:ma:other#room-x");
        assert!(root.room_snapshot("portal").is_none());
    }

    #[test]
    fn dig_to_overwrites_existing_exit_target() {
        let owner = "did:ma:owner";
        let mut root = RootActor::new([owner.to_string()]);
        root.set_runtime_did("did:ma:runtime");

        root.dig_passage(
            owner,
            CONCOURSE_ROOM,
            &["portal", "to", "did:ma:other#room-x"],
        )
        .expect("first dig to external room");
        let second = root
            .dig_passage(
                owner,
                CONCOURSE_ROOM,
                &["portal", "to", "did:ma:other#room-y"],
            )
            .expect("second dig to external room");
        assert_eq!(second.destination_url, "did:ma:other#room-y");

        let concourse = root
            .room_snapshot(CONCOURSE_ROOM)
            .expect("concourse snapshot");
        let portal_exits = concourse
            .exits
            .iter()
            .filter(|exit| exit.name == "portal")
            .collect::<Vec<_>>();
        assert_eq!(portal_exits.len(), 1, "expected exactly one portal exit");
        assert_eq!(portal_exits[0].target, "did:ma:other#room-y");
    }

    #[test]
    fn dig_to_requires_owner_from_concourse() {
        let owner = "did:ma:owner";
        let visitor = "did:ma:visitor";
        let mut root = RootActor::new([owner.to_string()]);
        root.set_runtime_did("did:ma:runtime");

        let result = root.dig_passage(
            visitor,
            CONCOURSE_ROOM,
            &["portal", "to", "did:ma:other#room-x"],
        );
        assert!(result.is_err());
    }

    #[test]
    fn entered_room_supports_essential_commands() {
        let owner = "did:ma:owner";
        let mut root = RootActor::new([owner.to_string()]);
        root.concourse_command(owner, "dig north to lounge")
            .expect("dig lounge");
        root.room_command(owner, "lounge", ":prop description a quiet room")
            .expect("set description");
        root.enter_entity(owner, "lounge", "{}")
            .expect("enter lounge");

        let look = root
            .room_command(owner, "lounge", ":look")
            .expect("look around");
        assert!(look.contains("lounge\na quiet room"));
        assert!(look.contains("north ->"));
        assert!(root.room_command(owner, "lounge", ":say hello").is_ok());
        assert!(root.room_command(owner, "lounge", ":emote waves").is_ok());
        assert_eq!(
            root.room_command(owner, "lounge", ":leave").expect("leave"),
            "left lounge"
        );
        assert!(root.room_command(owner, "lounge", ":say hello").is_err());
    }

    #[test]
    fn room_builds_irc_configuration_incrementally() {
        let owner = "did:ma:owner";
        let mut root = RootActor::new([owner.to_string()]);
        root.concourse_command(owner, "dig north to lounge")
            .expect("dig lounge");

        assert!(root.room_command(owner, "lounge", ":irc-connect").is_err());
        assert!(root
            .room_command(owner, "lounge", ":server 127.0.0.1:6667")
            .is_err());
        root.room_command(owner, "lounge", ":irc-server irc://127.0.0.1:6667")
            .expect("set server");
        root.room_command(owner, "lounge", ":irc-channel #ma-test")
            .expect("set channel");

        assert_eq!(
            root.room_command(owner, "lounge", ":irc-connect")
                .expect("connect config"),
            "connected #ma-test on irc://127.0.0.1:6667"
        );

        let config = root
            .room_command(owner, "lounge", ":config")
            .expect("room config");
        assert!(config.contains("owner: did:ma:owner"));
        assert!(config.contains("irc.server: irc://127.0.0.1:6667"));
        assert!(config.contains("irc.channel: #ma-test"));
        assert!(config.contains("irc.auto_connect: true"));
        assert!(config.contains("irc.active: true"));
    }

    #[test]
    fn irc_auto_connect_is_owner_settable_without_connecting() {
        let owner = "did:ma:owner";
        let visitor = "did:ma:visitor";
        let mut root = RootActor::new([owner.to_string()]);
        root.concourse_command(owner, "dig north to lounge")
            .expect("dig lounge");
        root.room_command(owner, "lounge", ":irc-server irc://127.0.0.1:6667")
            .expect("set server");
        root.room_command(owner, "lounge", ":irc-channel #chan")
            .expect("set channel");

        assert_eq!(
            root.room_command(owner, "lounge", ":irc-auto-connect")
                .expect("read auto_connect"),
            "off"
        );
        assert!(root
            .room_command(visitor, "lounge", ":irc-auto-connect on")
            .is_err());
        assert_eq!(
            root.room_command(owner, "lounge", ":irc-auto-connect on")
                .expect("enable auto_connect"),
            "auto_connect on"
        );
        {
            let lounge = root.entity_mut("lounge").expect("lounge");
            assert!(lounge.irc.as_ref().expect("binding").auto_connect);
            assert!(!lounge.irc_active, "auto_connect must not connect now");
        }
        assert_eq!(
            root.room_command(owner, "lounge", ":irc-auto-connect")
                .expect("read auto_connect"),
            "on"
        );
        assert_eq!(
            root.room_command(owner, "lounge", ":irc-auto-connect off")
                .expect("disable auto_connect"),
            "auto_connect off"
        );
    }

    #[test]
    fn only_owners_can_toggle_irc_connection() {
        let owner = "did:ma:owner";
        let visitor = "did:ma:visitor";
        let mut root = RootActor::new([owner.to_string()]);
        root.concourse_command(owner, "dig north to lounge")
            .expect("dig lounge");

        root.room_command(owner, "lounge", ":irc-server irc://127.0.0.1:6667")
            .expect("set server");
        root.room_command(owner, "lounge", ":irc-channel #chan")
            .expect("set channel");
        assert!(root.room_command(owner, "lounge", ":irc-connect").is_ok());

        assert!(root
            .room_command(visitor, "lounge", ":irc-disconnect")
            .is_err());
        assert!(root
            .room_command(visitor, "lounge", ":irc-connect")
            .is_err());
    }

    #[test]
    fn room_props_and_owner_commands() {
        let owner = "did:ma:owner";
        let visitor = "did:ma:visitor";
        let mut root = RootActor::new([owner.to_string()]);
        root.concourse_command(owner, "dig north to alpha")
            .expect("dig alpha");
        root.room_command(owner, "alpha", ":prop description first room")
            .expect("set description");

        assert_eq!(
            root.room_snapshot("alpha").expect("alpha").owner.as_deref(),
            Some(owner)
        );
        assert_eq!(
            root.room_command(owner, "alpha", ":prop description")
                .unwrap(),
            "first room"
        );

        // The owner can set name/description/locked and read them back.
        assert!(root.room_command(owner, "alpha", ":prop name Beta").is_ok());
        assert!(root
            .room_command(owner, "alpha", ":prop description changed_room")
            .is_ok());
        assert!(root
            .room_command(owner, "alpha", ":prop locked s3cret")
            .is_ok());
        assert_eq!(
            root.room_command(owner, "alpha", ":prop name").unwrap(),
            "Beta"
        );
        assert_eq!(
            root.room_command(owner, "alpha", ":prop locked").unwrap(),
            "s3cret"
        );

        // `owner` is protected: it is set via :owner, never :prop.
        assert!(root
            .room_command(owner, "alpha", ":prop owner did:ma:bob")
            .is_err());
        assert!(root
            .room_command(owner, "alpha", ":owner did:ma:bob")
            .is_ok());
        assert_eq!(
            root.room_snapshot("alpha").expect("alpha").owner.as_deref(),
            Some("did:ma:bob")
        );

        // A non-owner cannot set props or reassign ownership.
        assert!(root
            .room_command(visitor, "alpha", ":prop name Nope")
            .is_err());
        assert!(root
            .room_command(visitor, "alpha", ":owner did:ma:visitor")
            .is_err());
    }

    #[test]
    fn only_room_owner_can_dig_from_room() {
        let owner = "did:ma:owner";
        let mut root = RootActor::new([owner.to_string()]);
        root.set_runtime_did("did:ma:runtime");
        root.concourse_command(owner, "dig north to alpha")
            .expect("dig alpha");

        // Assign the room to alice; now only alice can dig from it.
        root.room_command(owner, "alpha", ":owner did:ma:alice")
            .expect("assign owner");

        assert!(root
            .dig_passage("did:ma:alice", "alpha", &["north", "to", "beta"])
            .is_ok());
        assert!(root
            .dig_passage("did:ma:bob", "alpha", &["east", "to", "gamma"])
            .is_err());
    }

    #[test]
    fn locked_room_requires_unlock_secret() {
        let owner = "did:ma:owner";
        let visitor = "did:ma:visitor";
        let mut root = RootActor::new([owner.to_string()]);
        root.concourse_command(owner, "dig north to alpha")
            .expect("dig alpha");

        assert!(root
            .room_command(owner, "alpha", ":prop locked s3cret")
            .is_ok());
        assert!(root.enter_entity(visitor, "alpha", "{}").is_err());
        assert!(root
            .room_command(visitor, "alpha", ":unlock wrong")
            .is_err());
        assert!(root
            .room_command(visitor, "alpha", ":unlock s3cret")
            .is_ok());
        root.entity_mut("alpha")
            .expect("alpha room")
            .policy
            .allow_did(visitor);
        assert!(root.enter_entity(visitor, "alpha", "{}").is_ok());

        // The room owner may unlock without presenting the secret.
        assert!(root
            .room_command(owner, "alpha", ":prop locked again")
            .is_ok());
        assert!(root.room_command(owner, "alpha", ":unlock").is_ok());
    }

    #[test]
    fn entities_use_kind_prefixed_fragments() {
        let mut root = RootActor::new(["did:ma:owner".to_string()]);
        root.concourse_command("did:ma:owner", "dig north to hidden")
            .expect("dig hidden");

        let fragments = root.entities().collect::<Vec<_>>();
        let hidden_fragment = fragments
            .iter()
            .find(|fragment| **fragment != "#concourse")
            .expect("hidden fragment exists");
        assert!(
            hidden_fragment.starts_with("#room-"),
            "room fragment should be kind-prefixed: {hidden_fragment}"
        );
        assert_ne!(*hidden_fragment, "#hidden");
    }

    #[test]
    fn room_ctx_contains_exits_and_optional_irc_binding() {
        let mut root = RootActor::new(["did:ma:owner".to_string()]);
        root.concourse_command("did:ma:owner", "dig north to alpha")
            .expect("dig alpha");
        root.concourse_command("did:ma:owner", "dig east to beta")
            .expect("dig beta");
        root.room_command("did:ma:owner", "alpha", ":prop description alpha room")
            .expect("set description");

        root.dig_passage(
            "did:ma:owner",
            "alpha",
            &["north", "to", "did:ma:runtime#room2"],
        )
        .expect("exit add");

        root.room_command("did:ma:owner", "alpha", ":irc-server irc://127.0.0.1")
            .expect("set IRC server");
        root.room_command("did:ma:owner", "alpha", ":irc-channel #chan")
            .expect("set IRC channel");

        let ctx = root
            .concourse_command("did:ma:owner", "ctx alpha")
            .expect("ctx output");
        assert!(ctx.contains("name: alpha"));
        assert!(ctx.contains("description: alpha room"));
        assert!(ctx.contains("- name: north"));
        assert!(ctx.contains("target: did:ma:runtime#room2"));
        assert!(ctx.contains("server: irc://127.0.0.1"));
    }

    #[test]
    fn room_graph_snapshot_contains_concourse_and_dug_rooms() {
        let mut root = RootActor::new(["did:ma:owner".to_string()]);
        root.concourse_command("did:ma:owner", "dig north to alpha")
            .expect("dig alpha");
        root.room_command("did:ma:owner", "alpha", ":prop description alpha room")
            .expect("set description");
        root.dig_passage(
            "did:ma:owner",
            "alpha",
            &["north", "to", "did:ma:runtime#north"],
        )
        .expect("add exit");

        let snapshot = root.room_graph_snapshot();
        assert!(snapshot.rooms.iter().any(|room| room.is_concourse));

        let alpha = snapshot
            .rooms
            .iter()
            .find(|room| room.label == "alpha")
            .expect("alpha room");
        assert_eq!(alpha.description, "alpha room");
        assert_eq!(alpha.exits.len(), 1);
        assert_eq!(alpha.exits[0].name, "north");
        assert_eq!(alpha.exits[0].target, "did:ma:runtime#north");
    }

    #[test]
    fn digging_a_room_links_concourse_exit_and_traverses_full_url() {
        let owner = "did:ma:owner";
        let mut root = RootActor::new([owner.to_string()]);
        root.concourse_command(owner, "dig lounge to lounge")
            .expect("dig lounge");

        let concourse = root
            .room_snapshot(CONCOURSE_ROOM)
            .expect("concourse snapshot");
        let exit = concourse
            .exits
            .iter()
            .find(|exit| exit.name == "lounge")
            .expect("concourse exit for lounge");
        assert!(
            exit.passage_fragment().starts_with("#passage-"),
            "exit fragment: {}",
            exit.passage_url
        );

        let room = root.room_snapshot("lounge").expect("lounge snapshot");
        let passage = root.find_passage(exit.passage_fragment()).expect("passage");
        assert!(room.fragment.starts_with("#room-"));
        assert!(passage
            .endpoints
            .iter()
            .any(|endpoint| endpoint == &room.fragment));
        assert_eq!(exit.name, "lounge");
    }

    #[test]
    fn exit_target_resolves_to_full_room_url() {
        let owner = "did:ma:owner";
        let mut root = RootActor::new([owner.to_string()]);
        root.concourse_command(owner, "dig north to alpha")
            .expect("dig alpha");

        let room = root.room_snapshot("alpha").expect("alpha snapshot");
        // Foreign full DID-URLs pass through untouched.
        assert_eq!(
            root.room_url("did:ma:rt", "did:ma:other#room-x"),
            Some("did:ma:other#room-x".to_string())
        );
        // Local room fragments resolve to the room's full DID-URL.
        let expected = format!("did:ma:rt{}", room.fragment);
        assert_eq!(root.room_url("did:ma:rt", &room.fragment), Some(expected));
        // Unknown targets are unresolvable (blocked on the wire).
        assert_eq!(root.room_url("did:ma:rt", "#missing"), None);
    }

    #[test]
    fn room_snapshot_exposes_exits_and_presence() {
        let owner = "did:ma:owner";
        let mut root = RootActor::new([owner.to_string()]);
        root.concourse_command(owner, "dig north to alpha")
            .expect("dig alpha");
        root.dig_passage(owner, "alpha", &["north", "to", "did:ma:other#room2"])
            .expect("exit add");
        root.enter_entity(owner, "alpha", "{}")
            .expect("enter alpha");

        let snapshot = root.room_snapshot("alpha").expect("alpha snapshot");
        assert_eq!(snapshot.label, "alpha");
        assert_eq!(snapshot.exits.len(), 1);
        assert!(snapshot.exits[0]
            .passage_fragment()
            .starts_with("#passage-"));
        assert!(snapshot.presence.iter().any(|p| p.did == owner));
    }

    #[test]
    fn root_bootstrap_sets_default_entrance_and_ctx_rev() {
        let mut root = RootActor::new(["did:ma:owner".to_string()]);
        root.set_runtime_did("did:ma:runtime");
        root.bootstrap_start();
        assert_eq!(
            root.start_room_url().as_deref(),
            Some("did:ma:runtime#concourse")
        );
        let rev = root.root_rev();
        root.set_root_prop("start", "did:ma:runtime#room-x");
        assert_eq!(root.root_prop("start"), Some("did:ma:runtime#room-x"));
        assert_eq!(root.root_rev(), rev + 1);
        root.set_root_prop("start", "not-a-did-url");
        assert!(root.start_room_url().is_none());
    }

    #[test]
    fn dig_passage_builds_passage_room_and_exit_reference() {
        let owner = "did:ma:owner";
        let mut root = RootActor::new([owner.to_string()]);
        root.set_runtime_did("did:ma:runtime");
        root.bootstrap_start();

        let outcome = root
            .dig_passage(
                owner,
                CONCOURSE_ROOM,
                &["north", "to", "garden", "back", "south"],
            )
            .expect("dig passage");
        assert_eq!(outcome.direction, "north");
        assert!(outcome.destination_url.starts_with("did:ma:runtime#room-"));

        let concourse = root.room_snapshot(CONCOURSE_ROOM).expect("concourse");
        let exit = concourse
            .exits
            .iter()
            .find(|exit| exit.name == "north")
            .expect("north exit");
        assert!(exit.passage_fragment().starts_with("#passage-"));

        let passage = root.find_passage(exit.passage_fragment()).expect("passage");
        assert_eq!(passage.endpoints.len(), 2);
        assert_eq!(passage.owner.as_deref(), Some(owner));
        assert!(passage.initial_endpoints.contains(&outcome.destination_url));

        let garden = root.room_snapshot("garden").expect("garden room");
        assert_eq!(garden.owner.as_deref(), Some(owner));
        let back = garden
            .exits
            .iter()
            .find(|exit| exit.name == "south")
            .expect("back exit");
        assert_eq!(back.passage_url, exit.passage_url);
    }

    #[test]
    fn dig_with_passage_did_rebinds_local_exit_in_place() {
        let owner = "did:ma:owner";
        let mut root = RootActor::new([owner.to_string()]);
        root.set_runtime_did("did:ma:runtime");
        root.dig_passage(owner, CONCOURSE_ROOM, &["north", "to", "lounge"])
            .expect("dig passage");
        let passage_url = root
            .room_snapshot(CONCOURSE_ROOM)
            .expect("concourse")
            .exits
            .into_iter()
            .find(|exit| exit.name == "north")
            .expect("north exit")
            .passage_url;

        let outcome = root
            .dig_passage(owner, CONCOURSE_ROOM, &[&passage_url, "Irc", "Concourse"])
            .expect("rebind passage");
        assert!(outcome.rebind);
        assert_eq!(outcome.direction, "Irc Concourse");

        let concourse = root.room_snapshot(CONCOURSE_ROOM).expect("concourse");
        assert_eq!(concourse.exits.len(), 1, "rename must not add an exit");
        assert_eq!(concourse.exits[0].name, "Irc Concourse");
        assert_eq!(concourse.exits[0].passage_url, passage_url);
    }

    #[test]
    fn dig_with_foreign_passage_did_rebinds_local_exit_in_place() {
        let owner = "did:ma:owner";
        let mut root = RootActor::new([owner.to_string()]);
        root.set_runtime_did("did:ma:runtime");
        let passage_url = "did:ma:other#passage-d50f1e934b7650ea";
        let passage_fragment = "#passage-d50f1e934b7650ea";

        root.register_exit(owner, CONCOURSE_ROOM, "portal", passage_url)
            .expect("register foreign passage");
        assert!(
            root.find_exit(passage_fragment).is_none(),
            "foreign passages are not locally addressable exits"
        );

        let outcome = root
            .dig_passage(
                owner,
                CONCOURSE_ROOM,
                &[passage_url, "The", "Grand", "Concourse"],
            )
            .expect("rebind foreign passage");
        assert!(outcome.rebind);
        assert_eq!(outcome.direction, "The Grand Concourse");

        let concourse = root.room_snapshot(CONCOURSE_ROOM).expect("concourse");
        assert_eq!(concourse.exits.len(), 1, "rename must not add an exit");
        let exit = &concourse.exits[0];
        assert_eq!(exit.name, "The Grand Concourse");
        assert_eq!(exit.passage_fragment(), passage_fragment);
        assert_eq!(exit.passage_url, passage_url);

        let exits = root.concourse_command(owner, "exits").expect("list exits");
        assert!(exits.contains(&format!("The Grand Concourse -> {passage_url}")));

        let filled = root
            .fill_exit(owner, CONCOURSE_ROOM, "The Grand Concourse")
            .expect("fill foreign exit");
        assert_eq!(filled.as_deref(), Some(passage_url));
        assert!(root
            .room_snapshot(CONCOURSE_ROOM)
            .expect("concourse")
            .exits
            .is_empty());

        assert!(root
            .dig_passage(
                owner,
                CONCOURSE_ROOM,
                &["did:ma:runtime#passage-missing", "Nope"]
            )
            .is_err());
    }

    #[test]
    fn legacy_exit_fragment_deserialises_and_normalises_to_full_url() {
        let exit: RoomExit = serde_json::from_str(
            r##"{"name":"north","target":"did:ma:other#room-x","fragment":"#passage-legacy"}"##,
        )
        .expect("legacy exit deserialises");
        assert_eq!(exit.passage_url, "#passage-legacy");

        let manifest = RootManifest {
            rooms: vec![RoomManifest {
                fragment: CONCOURSE_ROOM.to_string(),
                label: CONCOURSE_ROOM.to_string(),
                props: std::collections::HashMap::new(),
                exits: vec![exit],
                irc: None,
                children: Vec::new(),
            }],
            passages: Vec::new(),
            root_props: std::collections::HashMap::new(),
        };
        let mut root = RootActor::from_manifest(manifest, ["did:ma:owner".to_string()]);
        root.set_runtime_did("did:ma:runtime");
        let concourse = root.room_snapshot(CONCOURSE_ROOM).expect("concourse");
        assert_eq!(
            concourse.exits[0].passage_url,
            "did:ma:runtime#passage-legacy"
        );
    }

    #[test]
    fn foreign_passage_exit_survives_manifest_restore() {
        let owner = "did:ma:owner";
        let passage_url = "did:ma:other#passage-d50f1e934b7650ea";
        let manifest = RootManifest {
            rooms: vec![RoomManifest {
                fragment: CONCOURSE_ROOM.to_string(),
                label: CONCOURSE_ROOM.to_string(),
                props: [("name".to_string(), CONCOURSE_ROOM.to_string())]
                    .into_iter()
                    .collect(),
                exits: vec![RoomExit {
                    name: "grand".to_string(),
                    target: String::new(),
                    passage_url: passage_url.to_string(),
                }],
                irc: None,
                children: Vec::new(),
            }],
            passages: Vec::new(),
            root_props: std::collections::HashMap::new(),
        };
        let mut root = RootActor::from_manifest(manifest, [owner.to_string()]);
        root.set_runtime_did("did:ma:runtime");

        assert_eq!(
            root.passages().count(),
            0,
            "foreign exit is not a local passage"
        );
        let concourse = root.room_snapshot(CONCOURSE_ROOM).expect("concourse");
        assert_eq!(concourse.exits.len(), 1);
        assert_eq!(concourse.exits[0].passage_url, passage_url);
    }

    #[test]
    fn room_passage_exit_matches_foreign_passage_url() {
        let mut room = RoomActor::new("#room-x", "room-x", ChannelEntryPolicy::open());
        room.set_exit("grand", "", "did:ma:other#passage-d50f1e934b7650ea");

        assert!(room.has_passage_exit("did:ma:other#passage-d50f1e934b7650ea"));
        assert!(!room.has_passage_exit("did:ma:runtime#passage-d50f1e934b7650ea"));
    }

    #[test]
    fn room_direct_entry_is_idempotent_and_leave_removes_child() {
        let mut room = RoomActor::new("#room-x", "room-x", ChannelEntryPolicy::open());
        let (first, is_new) = room
            .enter_record("did:ma:alice", "Alice")
            .expect("direct enter");
        assert!(is_new);
        assert_eq!(first.kind, "h00man");
        assert_eq!(first.rev, 1);
        let (second, is_new_again) = room
            .enter_record("did:ma:alice", "Alice")
            .expect("repeat enter");
        assert!(!is_new_again);
        assert_eq!(second.rev, 1);

        let committed = room.commit_child(first);
        assert_eq!(committed.rev, 2);
        room.leave("did:ma:alice");
        assert!(!room.presence.contains_key("did:ma:alice"));
        room.leave("did:ma:alice");
    }

    #[test]
    fn local_cose_statements_round_trip_and_reject_tampering() {
        let did = Did::new_url(
            "k51qzi5uqu5dj9807pbuod1pplf0vxh8m4lfy3ewl9qbm2s8dsf9ugdf9gedhr",
            None::<String>,
        )
        .expect("test did");
        let runtime_did = did.base_id();
        let key = SigningKey::generate(did).expect("signing key");
        let issuer = format!("{runtime_did}#room-x");
        let fields = ctx_map(vec![
            ("intent", ctext("traverse")),
            ("did", ctext("did:ma:alice")),
            ("expiresAt", cuint(now_secs() + 60)),
        ]);
        let signed = sign_statement(&key, &issuer, &fields).expect("sign");
        let (verified_issuer, payload) =
            verify_local_statement(&signed, &key, &runtime_did).expect("verify");
        assert_eq!(verified_issuer, issuer);
        assert_eq!(text_field(&payload, "intent"), Some("traverse"));
        require_unexpired(&payload).expect("fresh");

        let mut tampered = signed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert!(verify_local_statement(&tampered, &key, &runtime_did).is_err());

        let expired = ctx_map(vec![("expiresAt", cuint(1))]);
        assert!(require_unexpired(&expired).is_err());
    }

    #[test]
    fn root_manifest_round_trips_passages_and_root_props() {
        let owner = "did:ma:owner";
        let mut root = RootActor::new([owner.to_string()]);
        root.set_runtime_did("did:ma:runtime");
        root.bootstrap_start();
        root.dig_passage(owner, CONCOURSE_ROOM, &["north", "to", "garden"])
            .expect("dig passage");
        let manifest = root.to_manifest();
        assert_eq!(manifest.passages.len(), 1);
        assert_eq!(
            manifest.root_props.get("start").map(String::as_str),
            Some("did:ma:runtime#concourse")
        );
        let mut restored = RootActor::from_manifest(manifest, [owner.to_string()]);
        restored.set_runtime_did("did:ma:runtime");
        assert!(restored.passages().count() == 1);
        assert_eq!(
            restored.start_room_url().as_deref(),
            Some("did:ma:runtime#concourse")
        );
    }

    #[test]
    fn runtime_owner_reclaims_a_room_from_a_stale_owner() {
        let owner = "did:ma:owner";
        let mut root = RootActor::new([owner.to_string()]);
        root.concourse_command(owner, "dig north to alpha")
            .expect("dig alpha");
        root.room_command(owner, "alpha", ":owner did:ma:ghost")
            .expect("assign stale owner");

        assert!(root.claim_room("did:ma:visitor", "alpha", "").is_err());
        assert!(root.claim_room(owner, "alpha", "").is_ok());
        assert_eq!(
            root.room_snapshot("alpha").expect("alpha").owner.as_deref(),
            Some(owner)
        );

        // A recovery secret still transfers ownership to a non-owner.
        root.room_command(owner, "alpha", ":owner did:ma:ghost")
            .expect("reassign stale owner");
        root.entity_mut("alpha")
            .expect("alpha")
            .set_prop("recovery-secret", "s3cret");
        assert!(root.claim_room("did:ma:other", "alpha", "wrong").is_err());
        assert!(root.claim_room("did:ma:visitor", "alpha", "s3cret").is_ok());
        assert_eq!(
            root.room_snapshot("alpha").expect("alpha").owner.as_deref(),
            Some("did:ma:visitor")
        );
    }

    #[test]
    fn restored_legacy_exits_become_traversable_passages() {
        let owner = "did:ma:owner";
        let manifest = RootManifest {
            rooms: vec![
                RoomManifest {
                    fragment: CONCOURSE_ROOM.to_string(),
                    label: CONCOURSE_ROOM.to_string(),
                    props: [("name".to_string(), CONCOURSE_ROOM.to_string())]
                        .into_iter()
                        .collect(),
                    exits: vec![RoomExit {
                        name: "hackeriet".to_string(),
                        target: "#room-garden".to_string(),
                        passage_url: "#exit-legacy".to_string(),
                    }],
                    irc: None,
                    children: Vec::new(),
                },
                RoomManifest {
                    fragment: "#room-garden".to_string(),
                    label: "hackeriet".to_string(),
                    props: [
                        ("name".to_string(), "hackeriet".to_string()),
                        ("owner".to_string(), owner.to_string()),
                    ]
                    .into_iter()
                    .collect(),
                    exits: Vec::new(),
                    irc: None,
                    children: Vec::new(),
                },
            ],
            passages: Vec::new(),
            root_props: std::collections::HashMap::new(),
        };
        let mut root = RootActor::from_manifest(manifest, [owner.to_string()]);
        root.set_runtime_did("did:ma:runtime");

        let concourse = root.room_snapshot(CONCOURSE_ROOM).expect("concourse");
        let exit = concourse
            .exits
            .iter()
            .find(|exit| exit.name == "hackeriet")
            .expect("hackeriet exit");
        assert!(
            exit.passage_url.starts_with("did:ma:runtime#passage-"),
            "{}",
            exit.passage_url
        );
        let passage = root
            .find_passage(exit.passage_fragment())
            .expect("migrated passage");
        assert_eq!(
            passage.endpoints,
            vec![
                "did:ma:runtime#concourse".to_string(),
                "did:ma:runtime#room-garden".to_string()
            ]
        );
        assert!(root.find_passage("#exit-legacy").is_none());

        // Binding the runtime DID again must not duplicate passages.
        let passage_count = root.passages().count();
        root.set_runtime_did("did:ma:runtime");
        assert_eq!(root.passages().count(), passage_count);
    }

    #[test]
    fn deleting_a_room_cleans_concourse_exit() {
        let owner = "did:ma:owner";
        let mut root = RootActor::new([owner.to_string()]);
        root.concourse_command(owner, "dig north to scrap")
            .expect("dig scrap");

        let concourse = root
            .room_snapshot(CONCOURSE_ROOM)
            .expect("concourse snapshot");
        assert!(concourse.exits.iter().any(|exit| exit.name == "north"));

        root.concourse_command(owner, "delete scrap")
            .expect("delete scrap");

        let concourse = root
            .room_snapshot(CONCOURSE_ROOM)
            .expect("concourse snapshot");
        assert!(!concourse.exits.iter().any(|exit| exit.name == "north"));
        assert!(root.room_snapshot("scrap").is_none());
    }

    #[test]
    fn recycle_room_removes_room_passages_and_exits() {
        let owner = "did:ma:owner";
        let visitor = "did:ma:visitor";
        let mut root = RootActor::new([owner.to_string()]);
        root.set_runtime_did("did:ma:runtime");
        root.concourse_command(owner, "dig north to scrap")
            .expect("dig scrap");
        let scrap = root.room_snapshot("scrap").expect("scrap");
        let exit = root
            .room_snapshot(CONCOURSE_ROOM)
            .expect("concourse")
            .exits
            .into_iter()
            .next()
            .expect("concourse exit");
        let passage_fragment = exit.passage_fragment().to_string();

        assert!(root.recycle_entity(visitor, &scrap.fragment).is_err());
        assert!(root.recycle_entity(owner, CONCOURSE_ROOM).is_err());

        let recycled = root
            .recycle_entity(owner, &scrap.fragment)
            .expect("recycle room");
        assert!(matches!(recycled, RecycledEntity::Room { .. }));
        assert!(root.room_snapshot("scrap").is_none());
        assert!(root.find_passage(&passage_fragment).is_none());
        assert!(root
            .room_snapshot(CONCOURSE_ROOM)
            .expect("concourse")
            .exits
            .is_empty());
    }

    #[test]
    fn recycle_passage_removes_exits_that_reference_it() {
        let owner = "did:ma:owner";
        let visitor = "did:ma:visitor";
        let mut root = RootActor::new([owner.to_string()]);
        root.set_runtime_did("did:ma:runtime");
        root.concourse_command(owner, "dig north to alpha")
            .expect("dig alpha");
        root.concourse_command(owner, "dig east to beta")
            .expect("dig beta");
        let east = root
            .room_snapshot(CONCOURSE_ROOM)
            .expect("concourse")
            .exits
            .into_iter()
            .find(|exit| exit.name == "east")
            .expect("east exit");
        let passage_fragment = east.passage_fragment().to_string();

        assert!(root.recycle_entity(visitor, &passage_fragment).is_err());

        let recycled = root
            .recycle_entity(owner, &passage_fragment)
            .expect("recycle passage");
        assert!(matches!(recycled, RecycledEntity::Passage { .. }));
        assert!(root.find_passage(&passage_fragment).is_none());
        let concourse = root.room_snapshot(CONCOURSE_ROOM).expect("concourse");
        assert!(!concourse.exits.iter().any(|exit| exit.name == "east"));
        assert!(concourse.exits.iter().any(|exit| exit.name == "north"));
    }

    #[test]
    fn room_owner_can_recycle_own_room() {
        let owner = "did:ma:owner";
        let alice = "did:ma:alice";
        let mut root = RootActor::new([owner.to_string()]);
        root.set_runtime_did("did:ma:runtime");
        root.concourse_command(owner, "dig north to alpha")
            .expect("dig alpha");
        root.room_command(owner, "alpha", &format!(":owner {alice}"))
            .expect("assign owner");
        let fragment = root.room_snapshot("alpha").expect("alpha").fragment;

        assert!(root.recycle_entity(alice, &fragment).is_ok());
        assert!(root.room_snapshot("alpha").is_none());
    }
}
