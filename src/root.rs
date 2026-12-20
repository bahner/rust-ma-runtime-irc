use std::collections::{HashMap, HashSet};

use anyhow::{anyhow, Result};
use nanoid::nanoid;
use noyalib::compat::serde_yaml;
use serde::{Deserialize, Serialize};

use crate::channel::{
    validate_irc_server_url, ChannelEntryPolicy, IrcBinding, PresenceRecord, RoomActor, RoomExit,
    RoomManifest, RoomSpec,
};

pub const CONCOURSE_ROOM: &str = "#concourse";

pub enum EnterResult {
    Joined,
    ConcourseGuide(String),
}

/// Minimal `:traverse` answer — the exit only says where it leads.
#[derive(Debug, Clone)]
pub struct TraverseReply {
    pub did: String,
    pub parent: String,
    pub text: String,
    pub exit: String,
    pub direction: String,
}

/// Plain room data for wire-level ctx assembly (the transport knows the
/// runtime DID and builds full actor addresses).
#[derive(Debug, Clone)]
pub struct RoomSnapshot {
    /// Internal fragment, including '#', e.g. "#room-a1b2c3d4e5".
    pub fragment: String,
    pub label: String,
    pub name: String,
    pub description: String,
    pub owner: Option<String>,
    pub locked: Option<String>,
    pub presence: Vec<PresenceRecord>,
    pub children: Vec<PresenceRecord>,
    pub exits: Vec<RoomExit>,
    pub rev: u64,
    /// Untrusted IRC channel occupants (the room-held fake-actor list).
    pub irc_occupants: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RoomGraphNode {
    pub fragment: String,
    pub label: String,
    pub description: String,
    pub exits: Vec<RoomExit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub irc: Option<IrcBinding>,
    pub presence_count: usize,
    pub is_concourse: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RoomGraphSnapshot {
    pub rooms: Vec<RoomGraphNode>,
}

/// Durable passage state: endpoints, ownership, lock, and narration slots.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PassageManifest {
    pub fragment: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default)]
    pub endpoints: Vec<String>,
    #[serde(default)]
    pub initial_endpoints: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub lock_secret: String,
    #[serde(default)]
    pub texts: HashMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct PassageActor {
    pub fragment: String,
    pub owner: Option<String>,
    pub endpoints: Vec<String>,
    pub initial_endpoints: Vec<String>,
    pub lock_secret: String,
    pub texts: HashMap<String, String>,
}

impl PassageActor {
    pub fn new(fragment: String, owner: Option<String>, endpoints: Vec<String>) -> Self {
        Self {
            fragment,
            owner,
            initial_endpoints: endpoints.clone(),
            endpoints,
            lock_secret: String::new(),
            texts: HashMap::new(),
        }
    }

    pub fn is_locked(&self) -> bool {
        !self.lock_secret.is_empty()
    }

    pub fn add_endpoint(&mut self, room: &str) {
        if !self.endpoints.iter().any(|endpoint| endpoint == room) {
            self.endpoints.push(room.to_string());
        }
    }

    pub fn remove_endpoint(&mut self, room: &str) {
        self.endpoints.retain(|endpoint| endpoint != room);
    }

    pub fn to_manifest(&self) -> PassageManifest {
        PassageManifest {
            fragment: self.fragment.clone(),
            owner: self.owner.clone(),
            endpoints: self.endpoints.clone(),
            initial_endpoints: self.initial_endpoints.clone(),
            lock_secret: self.lock_secret.clone(),
            texts: self.texts.clone(),
        }
    }

    pub fn from_manifest(manifest: PassageManifest) -> Self {
        Self {
            fragment: manifest.fragment,
            owner: manifest.owner,
            endpoints: manifest.endpoints,
            initial_endpoints: manifest.initial_endpoints,
            lock_secret: manifest.lock_secret,
            texts: manifest.texts,
        }
    }
}

/// What a successful `:recycle` removed.
#[derive(Debug, Clone)]
pub enum RecycledEntity {
    Room { fragment: String, label: String },
    Passage { fragment: String },
}

/// The result of a standard lambda-ma `dig` building a passage.
#[derive(Debug, Clone)]
pub struct DigPassageOutcome {
    pub direction: String,
    pub source_fragment: String,
    pub destination_url: String,
    pub message: String,
    /// True when an existing passage was rebound under a local name rather
    /// than a new passage being dug.
    pub rebind: bool,
}

/// The serialisable root manifest: a single DAG-CBOR node holding every room's
/// durable state (identity, props, exits), passages, and root props. Transient
/// presence, IRC sessions, root ownership, and claim state are not persisted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootManifest {
    pub rooms: Vec<RoomManifest>,
    #[serde(default)]
    pub passages: Vec<PassageManifest>,
    #[serde(default)]
    pub root_props: HashMap<String, String>,
}

#[derive(Debug)]
pub struct RootActor {
    owners: HashSet<String>,
    claimed_by: Option<String>,
    entities: HashMap<String, RoomActor>,
    labels: HashMap<String, String>,
    passages: HashMap<String, PassageActor>,
    root_props: HashMap<String, String>,
    root_rev: u64,
    runtime_did: String,
}

impl RootActor {
    pub fn new(owners: impl IntoIterator<Item = String>) -> Self {
        let mut entities = HashMap::new();
        entities.insert(
            CONCOURSE_ROOM.to_string(),
            RoomActor::new(CONCOURSE_ROOM, CONCOURSE_ROOM, ChannelEntryPolicy::open()),
        );
        let mut labels = HashMap::new();
        labels.insert(CONCOURSE_ROOM.to_string(), CONCOURSE_ROOM.to_string());

        Self {
            owners: owners.into_iter().collect(),
            claimed_by: None,
            entities,
            labels,
            passages: HashMap::new(),
            root_props: HashMap::new(),
            root_rev: 0,
            runtime_did: String::new(),
        }
    }

    /// Bind the runtime's own DID (used to build full actor URLs) and upgrade
    /// legacy exits from restored manifests to passages.
    pub fn set_runtime_did(&mut self, runtime_did: &str) {
        self.runtime_did = runtime_did.to_string();
        self.normalise_exit_passage_urls();
        self.migrate_legacy_exits();
    }

    /// Upgraded manifests stored only the bare `#passage-…` fragment on an
    /// exit. Stored exit references are full passage DID-URLs, so resolve
    /// legacy fragment values against this runtime's DID on restore.
    fn normalise_exit_passage_urls(&mut self) {
        if self.runtime_did.is_empty() {
            return;
        }
        let runtime_did = self.runtime_did.clone();
        for room in self.entities.values_mut() {
            for exit in &mut room.exits {
                if exit.passage_url.starts_with('#') {
                    exit.passage_url = format!("{runtime_did}{}", exit.passage_url);
                }
            }
        }
    }

    /// Upgrade exits from manifests written before passages existed.
    ///
    /// A legacy exit was only an `#exit-…` fragment pointing at a room target.
    /// Traversal now travels through a passage actor, so each such exit becomes
    /// a one-way passage between its room and its resolved destination, and
    /// the exit is re-addressed to that passage.
    fn migrate_legacy_exits(&mut self) {
        if self.runtime_did.is_empty() {
            return;
        }
        let runtime_did = self.runtime_did.clone();
        let mut legacy = Vec::new();
        for (room_fragment, room) in &self.entities {
            let source_url = format!("{runtime_did}{room_fragment}");
            for exit in &room.exits {
                if !exit.is_local_passage(&runtime_did)
                    || self.passages.contains_key(exit.passage_fragment())
                {
                    continue;
                }
                let Some(destination_url) = self.room_url(&runtime_did, &exit.target) else {
                    continue;
                };
                let exit_fragment = exit.passage_fragment().to_string();
                let existing_passage_fragment = exit_fragment
                    .starts_with("#passage-")
                    .then_some(exit_fragment);
                legacy.push((
                    room_fragment.clone(),
                    exit.name.clone(),
                    existing_passage_fragment,
                    source_url.clone(),
                    destination_url,
                    room.owner().map(str::to_string),
                ));
            }
        }
        for (room_fragment, exit_name, existing_fragment, source_url, destination_url, owner) in
            legacy
        {
            let fragment = existing_fragment.unwrap_or_else(|| self.generate_passage_fragment());
            self.passages.insert(
                fragment.clone(),
                PassageActor::new(fragment.clone(), owner, vec![source_url, destination_url]),
            );
            if let Some(room) = self.entities.get_mut(&room_fragment) {
                if let Some(exit) = room.exits.iter_mut().find(|exit| exit.name == exit_name) {
                    exit.passage_url = format!("{runtime_did}{fragment}");
                }
            }
        }
    }

    fn generate_passage_fragment(&self) -> String {
        loop {
            let fragment = format!("#passage-{}", nanoid!(10));
            if !self.passages.contains_key(fragment.as_str()) {
                return fragment;
            }
        }
    }

    pub fn runtime_did(&self) -> &str {
        &self.runtime_did
    }

    /// Bootstrap root's `start` prop to the default entry room when unset.
    pub fn bootstrap_start(&mut self) {
        if !self.root_props.contains_key("start") && !self.runtime_did.is_empty() {
            self.root_props.insert(
                "start".to_string(),
                format!(
                    "{}#{}",
                    self.runtime_did,
                    CONCOURSE_ROOM.trim_start_matches('#')
                ),
            );
        }
    }

    pub fn root_prop(&self, key: &str) -> Option<&str> {
        self.root_props.get(key).map(String::as_str)
    }

    pub fn set_root_prop(&mut self, key: &str, value: &str) {
        if value.is_empty() {
            self.root_props.remove(key);
        } else {
            self.root_props.insert(key.to_string(), value.to_string());
        }
        self.root_rev = self.root_rev.saturating_add(1);
    }

    pub fn root_rev(&self) -> u64 {
        self.root_rev
    }

    pub fn start_room_url(&self) -> Option<String> {
        self.root_prop("start")
            .map(str::trim)
            .filter(|value| crate::protocol::is_full_did_url(value))
            .map(str::to_string)
    }

    pub fn actor_url(&self, fragment: &str) -> String {
        format!("{}{}", self.runtime_did, fragment)
    }

    /// Build the serialisable manifest from the current in-memory root,
    /// keeping rooms with their durable props/exits and admitted children.
    pub fn to_manifest(&self) -> RootManifest {
        let mut rooms = self
            .entities
            .values()
            .map(|room| {
                let mut children = room.children.values().cloned().collect::<Vec<_>>();
                children.sort_by(|left, right| left.did.cmp(&right.did));
                RoomManifest {
                    fragment: room.fragment.clone(),
                    label: room.label.clone(),
                    props: room.props.clone(),
                    exits: room.exits.clone(),
                    irc: room.irc.clone(),
                    children,
                }
            })
            .collect::<Vec<_>>();
        // Deterministic ordering so an unchanged root keeps a stable CID.
        rooms.sort_by(|left, right| left.fragment.cmp(&right.fragment));
        let mut passages = self
            .passages
            .values()
            .map(PassageActor::to_manifest)
            .collect::<Vec<_>>();
        passages.sort_by(|left, right| left.fragment.cmp(&right.fragment));
        RootManifest {
            rooms,
            passages,
            root_props: self.root_props.clone(),
        }
    }

    /// Rebuild the root from a persisted manifest. Transient state starts
    /// empty and the configured owners are supplied by the caller.
    pub fn from_manifest(manifest: RootManifest, owners: impl IntoIterator<Item = String>) -> Self {
        let mut entities = HashMap::new();
        let mut labels = HashMap::new();
        for room in manifest.rooms {
            labels.insert(room.label.clone(), room.fragment.clone());
            entities.insert(room.fragment.clone(), RoomActor::from_manifest(room));
        }
        // `#concourse` always exists, even for a first-run or partial manifest.
        if !entities.contains_key(CONCOURSE_ROOM) {
            entities.insert(
                CONCOURSE_ROOM.to_string(),
                RoomActor::new(CONCOURSE_ROOM, CONCOURSE_ROOM, ChannelEntryPolicy::open()),
            );
            labels.insert(CONCOURSE_ROOM.to_string(), CONCOURSE_ROOM.to_string());
        }
        let passages = manifest
            .passages
            .into_iter()
            .map(|passage| {
                (
                    passage.fragment.clone(),
                    PassageActor::from_manifest(passage),
                )
            })
            .collect();
        Self {
            owners: owners.into_iter().collect(),
            claimed_by: None,
            entities,
            labels,
            passages,
            root_props: manifest.root_props,
            root_rev: 0,
            runtime_did: String::new(),
        }
    }

    pub fn claim(&mut self, caller: &str) -> Result<()> {
        if let Some(current) = &self.claimed_by {
            if current == caller {
                return Ok(());
            }
            return Err(anyhow!("#root already claimed by another DID"));
        }
        self.claimed_by = Some(caller.to_string());
        Ok(())
    }

    pub fn is_owner(&self, did: &str) -> bool {
        self.owners.contains(did)
    }

    pub fn owners(&self) -> impl Iterator<Item = &str> {
        self.owners.iter().map(String::as_str)
    }

    /// Claim a room. An unowned room is claimed by the caller, the current
    /// owner keeps it, and a valid recovery secret transfers it. Runtime
    /// owners from the configuration may always reclaim stale ownership.
    pub fn claim_room(&mut self, caller: &str, room: &str, secret: &str) -> Result<()> {
        let fragment = self.resolve_entity_fragment(room)?;
        let caller_is_owner = self.is_owner(caller);
        let room = self
            .entities
            .get_mut(&fragment)
            .ok_or_else(|| anyhow!("entity not found"))?;
        match room.owner().map(str::to_string) {
            None => {
                room.set_owner(Some(caller));
                Ok(())
            }
            Some(owner) if owner == caller => Ok(()),
            Some(_) if caller_is_owner => {
                room.set_prop("recovery-secret", "");
                room.set_owner(Some(caller));
                Ok(())
            }
            Some(_) => {
                let recovery = room.get_prop("recovery-secret").unwrap_or("").to_string();
                if !secret.is_empty() && secret == recovery {
                    room.set_prop("recovery-secret", "");
                    room.set_owner(Some(caller));
                    Ok(())
                } else {
                    Err(anyhow!("room is already owned"))
                }
            }
        }
    }

    /// Create a room owned by `owner` and register its label. Returns the new
    /// room's fragment. The caller is responsible for linking it to a parent.
    fn create_room(&mut self, owner: &str, spec: &RoomSpec) -> Result<String> {
        let label = spec.label.clone();
        if label.trim_start_matches('#') == CONCOURSE_ROOM.trim_start_matches('#') {
            return Err(anyhow!("#concourse is a reserved room"));
        }
        if self.labels.contains_key(label.as_str()) {
            return Err(anyhow!("entity label already exists"));
        }

        let fragment = self.generate_fragment();
        self.labels.insert(label.clone(), fragment.clone());
        self.entities.insert(
            fragment.clone(),
            RoomActor::from_spec(
                fragment.clone(),
                spec.clone(),
                Some(owner.to_string()),
                ChannelEntryPolicy::open(),
            ),
        );
        Ok(fragment)
    }

    pub fn find_passage(&self, fragment: &str) -> Option<&PassageActor> {
        self.passages.get(fragment)
    }

    pub fn passage_mut(&mut self, fragment: &str) -> Option<&mut PassageActor> {
        self.passages.get_mut(fragment)
    }

    pub fn has_passage(&self, fragment: &str) -> bool {
        self.passages.contains_key(fragment)
    }

    pub fn passages(&self) -> impl Iterator<Item = &PassageActor> {
        self.passages.values()
    }

    pub fn remove_passage(&mut self, fragment: &str) -> Option<PassageActor> {
        self.passages.remove(fragment)
    }

    /// Return the local passage fragment when `passage_url` names a passage
    /// this runtime hosts; foreign passage URLs yield `None`.
    fn local_passage_fragment(&self, passage_url: &str) -> Option<String> {
        let (authority, fragment) = passage_url.split_once('#')?;
        if authority != self.runtime_did {
            return None;
        }
        let fragment = format!("#{fragment}");
        self.passages.contains_key(&fragment).then_some(fragment)
    }

    /// True when `passage_url` is a local passage we host or a passage in
    /// another runtime that we can still address over RPC.
    pub fn can_route_passage(&self, passage_url: &str) -> bool {
        let Some((authority, fragment)) = passage_url.split_once('#') else {
            return false;
        };
        authority != self.runtime_did || self.passages.contains_key(&format!("#{fragment}"))
    }

    /// Resolve the destination room for a passage exit. Local passages use the
    /// other endpoint; foreign passages keep any target an existing exit had.
    fn passage_exit_target(
        &self,
        source_fragment: &str,
        passage_url: &str,
        passage_fragment: &str,
        local_passage_fragment: Option<&str>,
    ) -> String {
        let source_url = self.actor_url(source_fragment);
        if let Some(fragment) = local_passage_fragment {
            return self
                .passages
                .get(fragment)
                .and_then(|passage| {
                    passage
                        .endpoints
                        .iter()
                        .find(|endpoint| **endpoint != source_url)
                })
                .cloned()
                .unwrap_or_default();
        }
        self.entities
            .get(source_fragment)
            .and_then(|room| {
                let existing = room
                    .exits
                    .iter()
                    .find(|exit| exit.passage_url == passage_url)
                    .or_else(|| {
                        room.exits
                            .iter()
                            .find(|exit| exit.passage_fragment() == passage_fragment)
                    });
                existing.map(|exit| exit.target.clone())
            })
            .unwrap_or_default()
    }

    /// Standard lambda-ma `dig <direction> [to <name-or-did>] [back <direction>] [with ...]`.
    /// Creates a passage owned by the caller and, when `to` names no existing
    /// room, a new private room owned by the caller. Does not enter either
    /// room; the client follows the `:dig` event with a traversal intent.
    pub fn dig_passage(
        &mut self,
        caller: &str,
        source: &str,
        tokens: &[&str],
    ) -> Result<DigPassageOutcome> {
        let source_fragment = self.resolve_entity_fragment(source)?;
        {
            let room = self
                .entities
                .get(&source_fragment)
                .ok_or_else(|| anyhow!("entity not found"))?;
            let owner_is_caller = room.owner() == Some(caller);
            if !owner_is_caller && !self.is_owner(caller) {
                return Err(anyhow!("only the room owner may dig from this room"));
            }
        }

        let Some(first) = tokens
            .first()
            .copied()
            .filter(|value| !value.trim().is_empty())
        else {
            return Err(anyhow!("dig requires a direction or passage DID-URL"));
        };

        // `dig <passage-did-url> <name...>` rebinds an existing passage under
        // a local exit name. Every remaining word is part of the cosmetic name.
        if first.starts_with("did:") {
            if !crate::protocol::is_full_did_url(first) {
                return Err(anyhow!(
                    "passage must be a full DID-URL (did:ma:...#fragment)"
                ));
            }
            let name = tokens.get(1..).unwrap_or_default().join(" ");
            let name = name.trim();
            if name.is_empty() {
                return Err(anyhow!("usage: dig <passage-did-url> <name>"));
            }
            if name.starts_with("did:") {
                return Err(anyhow!("the local exit name must not be a DID or DID-URL"));
            }
            let (passage_authority, fragment) = first
                .split_once('#')
                .ok_or_else(|| anyhow!("passage DID-URL needs a fragment"))?;
            let passage_fragment = format!("#{fragment}");
            let local_passage_fragment = self.local_passage_fragment(first);
            let foreign = passage_authority != self.runtime_did;
            if !foreign && local_passage_fragment.is_none() {
                return Err(anyhow!("unknown passage '{first}'"));
            }
            let source_url = self.actor_url(&source_fragment);
            let target = self.passage_exit_target(
                &source_fragment,
                first,
                &passage_fragment,
                local_passage_fragment.as_deref(),
            );
            let room = self
                .entities
                .get_mut(&source_fragment)
                .ok_or_else(|| anyhow!("entity not found"))?;
            room.set_exit(name, &target, first);
            if let Some(fragment) = &local_passage_fragment {
                if let Some(passage) = self.passages.get_mut(fragment) {
                    passage.add_endpoint(&source_url);
                }
            }
            return Ok(DigPassageOutcome {
                direction: name.to_string(),
                source_fragment,
                destination_url: target,
                message: format!("bound exit {name} to passage {first}"),
                rebind: true,
            });
        }

        let direction = first.to_string();
        #[derive(Default)]
        struct Parsed {
            destination: Option<String>,
            back: Option<String>,
            with: Option<String>,
        }
        let mut parsed = Parsed::default();
        let mut index = 1usize;
        while index < tokens.len() {
            match tokens[index] {
                "to" => {
                    index += 1;
                    let mut words = Vec::new();
                    while index < tokens.len() && !matches!(tokens[index], "to" | "back" | "with") {
                        words.push(tokens[index]);
                        index += 1;
                    }
                    if words.is_empty() {
                        return Err(anyhow!("dig to requires a room name or DID-URL"));
                    }
                    parsed.destination = Some(words.join(" "));
                }
                "back" => {
                    index += 1;
                    let Some(back) = tokens.get(index).copied().filter(|value| !value.is_empty())
                    else {
                        return Err(anyhow!("dig back requires a direction"));
                    };
                    parsed.back = Some(back.to_string());
                    index += 1;
                }
                "with" => {
                    parsed.with = Some(tokens[index + 1..].join(" "));
                    break;
                }
                other => {
                    return Err(anyhow!("unsupported dig token '{other}'"));
                }
            }
        }
        let _ = parsed.with;

        let source_url = self.actor_url(&source_fragment);
        let mut destination_fragment: Option<String> = None;
        let destination_url = match parsed.destination.as_deref() {
            Some(target) if target.starts_with("did:") => {
                if !crate::protocol::is_full_did_url(target) {
                    return Err(anyhow!(
                        "dig to requires a full DID-URL (did:ma:...#fragment)"
                    ));
                }
                target.to_string()
            }
            Some(name) => {
                let fragment = if let Ok(existing) = self.resolve_entity_fragment(name) {
                    existing
                } else {
                    let label = name.trim().to_string();
                    if label.trim_start_matches('#') == CONCOURSE_ROOM.trim_start_matches('#') {
                        return Err(anyhow!("#concourse is a reserved room"));
                    }
                    if self.labels.contains_key(label.as_str()) {
                        return Err(anyhow!("entity label already exists"));
                    }
                    let spec = RoomSpec {
                        label: label.clone(),
                        description: String::new(),
                    };
                    let fragment = self.create_room(caller, &spec)?;
                    if let Some(room) = self.entities.get_mut(&fragment) {
                        room.policy = ChannelEntryPolicy::closed();
                        room.set_prop("public", "false");
                    }
                    fragment
                };
                destination_fragment = Some(fragment.clone());
                self.actor_url(&fragment)
            }
            None => {
                let label = format!("room-{}", nanoid!(6));
                let spec = RoomSpec {
                    label,
                    description: String::new(),
                };
                let fragment = self.create_room(caller, &spec)?;
                if let Some(room) = self.entities.get_mut(&fragment) {
                    room.policy = ChannelEntryPolicy::closed();
                    room.set_prop("public", "false");
                }
                destination_fragment = Some(fragment.clone());
                self.actor_url(&fragment)
            }
        };

        let passage_fragment = self.generate_passage_fragment();
        let endpoints = vec![source_url.clone(), destination_url.clone()];
        self.passages.insert(
            passage_fragment.clone(),
            PassageActor::new(
                passage_fragment.clone(),
                Some(caller.to_string()),
                endpoints,
            ),
        );

        let passage_url = self.actor_url(&passage_fragment);
        let target_for_exit = destination_fragment
            .clone()
            .unwrap_or_else(|| destination_url.clone());
        if let Some(room) = self.entities.get_mut(&source_fragment) {
            room.set_exit(&direction, &target_for_exit, &passage_url);
        }
        if let Some(dest_fragment) = destination_fragment.as_deref() {
            let back_direction = parsed.back.as_deref().unwrap_or(&direction);
            if let Some(room) = self.entities.get_mut(dest_fragment) {
                room.ensure_exit(back_direction, &source_fragment, &passage_url);
            }
        }

        Ok(DigPassageOutcome {
            direction: direction.clone(),
            source_fragment,
            destination_url: destination_url.clone(),
            message: format!("dug passage {passage_fragment} {direction} -> {destination_url}"),
            rebind: false,
        })
    }

    /// Remove a local exit by direction. Returns the passage DID-URL if the
    /// exit referenced a passage.
    pub fn fill_exit(
        &mut self,
        caller: &str,
        source: &str,
        direction: &str,
    ) -> Result<Option<String>> {
        let source_fragment = self.resolve_entity_fragment(source)?;
        let source_url = self.actor_url(&source_fragment);
        let (passage_fragment, passage_url) = {
            let room = self
                .entities
                .get(&source_fragment)
                .ok_or_else(|| anyhow!("entity not found"))?;
            if room.owner() != Some(caller) && !self.is_owner(caller) {
                return Err(anyhow!("only the room owner may fill an exit"));
            }
            let Some(exit) = room.exit_named(direction) else {
                return Err(anyhow!("exit not found"));
            };
            (
                exit.passage_fragment().to_string(),
                exit.passage_url.clone(),
            )
        };
        self.entities
            .get_mut(&source_fragment)
            .expect("room exists")
            .remove_exit(direction)?;
        if self.local_passage_fragment(&passage_url).is_some() {
            if let Some(passage) = self.passages.get_mut(&passage_fragment) {
                passage.remove_endpoint(&source_url);
            }
        }
        Ok(Some(passage_url))
    }

    /// Register an existing passage DID-URL as a local exit.
    pub fn register_exit(
        &mut self,
        caller: &str,
        source: &str,
        name: &str,
        passage_url: &str,
    ) -> Result<()> {
        let source_fragment = self.resolve_entity_fragment(source)?;
        let room = self
            .entities
            .get(&source_fragment)
            .ok_or_else(|| anyhow!("entity not found"))?;
        if room.owner() != Some(caller) && !self.is_owner(caller) {
            return Err(anyhow!("only the room owner may register an exit"));
        }
        if !crate::protocol::is_full_did_url(passage_url) {
            return Err(anyhow!("passage must be a full DID-URL"));
        }
        let passage_fragment = passage_url
            .split_once('#')
            .map(|(_, fragment)| format!("#{fragment}"))
            .ok_or_else(|| anyhow!("passage DID-URL needs a fragment"))?;
        let source_url = self.actor_url(&source_fragment);
        let local_passage_fragment = self.local_passage_fragment(passage_url);
        let target = self.passage_exit_target(
            &source_fragment,
            passage_url,
            &passage_fragment,
            local_passage_fragment.as_deref(),
        );
        let room = self
            .entities
            .get_mut(&source_fragment)
            .ok_or_else(|| anyhow!("entity not found"))?;
        room.set_exit(name, &target, passage_url);
        if let Some(fragment) = &local_passage_fragment {
            if let Some(passage) = self.passages.get_mut(fragment) {
                passage.add_endpoint(&source_url);
            }
        }
        Ok(())
    }

    fn generate_fragment(&self) -> String {
        loop {
            // Kind-prefixed fragment per the lambda-ma reference: dug rooms
            // are born as `room-<random>`, never a bare nanoid.
            let fragment = format!("#room-{}", nanoid!(10));
            if !self.entities.contains_key(fragment.as_str()) {
                return fragment;
            }
        }
    }

    /// Recycle any local entity (room or passage) addressed by fragment.
    ///
    /// A room owner or a runtime owner may recycle a room; a passage owner or
    /// a runtime owner may recycle a passage. Recycling a room removes exits
    /// pointing at it everywhere, strips its URL from passage endpoints and
    /// drops passages left with fewer than two endpoints. Recycling a passage
    /// removes every local exit that referenced it.
    pub fn recycle_entity(
        &mut self,
        caller: &str,
        name_or_fragment: &str,
    ) -> Result<RecycledEntity> {
        let fragment = if self.entities.contains_key(name_or_fragment)
            || self.passages.contains_key(name_or_fragment)
        {
            name_or_fragment.to_string()
        } else if self
            .passages
            .contains_key(&format!("#{}", name_or_fragment.trim_start_matches('#')))
        {
            format!("#{}", name_or_fragment.trim_start_matches('#'))
        } else {
            self.resolve_entity_fragment(name_or_fragment)?
        };
        if fragment == CONCOURSE_ROOM {
            return Err(anyhow!("#concourse cannot be recycled"));
        }

        if self.entities.contains_key(fragment.as_str()) {
            let (label, owner) = {
                let room = self.entities.get(&fragment).expect("room exists");
                (room.label.clone(), room.owner().map(str::to_string))
            };
            if !self.is_owner(caller) && owner.as_deref() != Some(caller) {
                return Err(anyhow!("only the room owner may recycle a room"));
            }
            self.entities.remove(&fragment);
            self.labels.remove(&label);
            let room_url = self.actor_url(&fragment);
            let mut orphaned_passages = Vec::new();
            for (passage_fragment, passage) in self.passages.iter_mut() {
                passage.remove_endpoint(&room_url);
                if passage.endpoints.len() < 2 {
                    orphaned_passages.push(passage_fragment.clone());
                }
            }
            for passage_fragment in orphaned_passages {
                self.passages.remove(&passage_fragment);
                let passage_url = self.actor_url(&passage_fragment);
                self.drop_passage_exits(&passage_fragment, &passage_url);
            }
            // Drop exits that pointed at the recycled room (concourse links and
            // any local fragment/label targets) so they never resolve to a dead
            // address on the wire.
            for room in self.entities.values_mut() {
                room.exits.retain(|exit| {
                    exit.target != fragment
                        && exit.target != label
                        && !exit.target.ends_with(fragment.as_str())
                });
            }
            Ok(RecycledEntity::Room { fragment, label })
        } else if let Some(passage) = self.passages.get(fragment.as_str()) {
            if !self.is_owner(caller) && passage.owner.as_deref() != Some(caller) {
                return Err(anyhow!("only the passage owner may recycle a passage"));
            }
            self.passages.remove(&fragment);
            let passage_url = self.actor_url(&fragment);
            self.drop_passage_exits(&fragment, &passage_url);
            Ok(RecycledEntity::Passage { fragment })
        } else {
            Err(anyhow!("entity not found"))
        }
    }

    fn drop_passage_exits(&mut self, passage_fragment: &str, passage_url: &str) {
        for room in self.entities.values_mut() {
            room.exits.retain(|exit| {
                exit.passage_fragment() != passage_fragment && exit.passage_url != passage_url
            });
        }
    }

    pub fn enter_entity(
        &mut self,
        did: &str,
        entity_or_label: &str,
        ctx: &str,
    ) -> Result<EnterResult> {
        let fragment = self.resolve_entity_fragment(entity_or_label)?;
        let room = self
            .entities
            .get_mut(fragment.as_str())
            .ok_or_else(|| anyhow!("entity not found"))?;
        room.enter(did, ctx)?;

        if fragment == CONCOURSE_ROOM {
            return Ok(EnterResult::ConcourseGuide(self.concourse_instructions()));
        }

        Ok(EnterResult::Joined)
    }

    pub fn concourse_instructions(&self) -> String {
        let mut exits = self
            .entities
            .values()
            .filter(|entity| entity.fragment.as_str() != CONCOURSE_ROOM)
            .map(|entity| entity.label.clone())
            .collect::<Vec<_>>();
        exits.sort_unstable();

        let exits_text = if exits.is_empty() {
            "(no rooms yet)".to_string()
        } else {
            exits.join(", ")
        };

        format!(
            "Welcome to #concourse\nUse dig <direction> [to <room-or-did-url>] [back <direction>] to build a passage, or dig <passage-did-url> <name...> to rebind a local exit.\nRemove a local exit with fill <direction>; register an existing passage with exit <name> <passage-did-url>.\nSet room description: describe <room> <text_with_underscores>\nDelete room: delete <name>\nShow room ctx: ctx <room>\nList room exits: exits\nInside a room: :config, :prop <key> [value], :owner <did>, :unlock [secret], :dig, :fill, and IRC config with :irc-server, :irc-channel, :irc-auto-connect, then :irc-connect (owners only).\nKnown rooms: {exits_text}"
        )
    }

    pub fn concourse_command(&mut self, caller: &str, input: &str) -> Result<String> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Ok(self.concourse_instructions());
        }

        let mut parts = trimmed.split_whitespace();
        let raw_cmd = parts.next().unwrap_or_default();
        let cmd = raw_cmd.trim_start_matches(':').to_ascii_lowercase();

        match cmd.as_str() {
            "help" | "look" => Ok(self.concourse_instructions()),
            "exits" | "list" => {
                let Some(room) = self.entities.get(CONCOURSE_ROOM) else {
                    return Ok("(no exits)".to_string());
                };
                if room.exits.is_empty() {
                    Ok("(no exits)".to_string())
                } else {
                    Ok(room
                        .exits
                        .iter()
                        .map(|exit| format!("{} -> {}", exit.name, exit.passage_url))
                        .collect::<Vec<_>>()
                        .join("\n"))
                }
            }
            "dig" => {
                let args = parts.collect::<Vec<_>>();
                let outcome = self.dig_passage(caller, CONCOURSE_ROOM, &args)?;
                Ok(outcome.message)
            }
            "fill" => {
                let Some(direction) = parts.next() else {
                    return Err(anyhow!("usage: fill <direction>"));
                };
                self.fill_exit(caller, CONCOURSE_ROOM, direction)?;
                Ok(format!("filled {direction}"))
            }
            "exit" => {
                let Some(name) = parts.next() else {
                    return Err(anyhow!("usage: exit <name> <passage-did-url>"));
                };
                let Some(passage_url) = parts.next() else {
                    return Err(anyhow!("usage: exit <name> <passage-did-url>"));
                };
                self.register_exit(caller, CONCOURSE_ROOM, name, passage_url)?;
                Ok(format!("registered exit {name} -> {passage_url}"))
            }
            "describe" => {
                let Some(room) = parts.next() else {
                    return Err(anyhow!("usage: describe <room> <text_with_underscores>"));
                };
                let description = parts.collect::<Vec<_>>().join(" ");
                if description.is_empty() {
                    return Err(anyhow!("usage: describe <room> <text_with_underscores>"));
                }
                let room_actor = self
                    .entity_mut(room)
                    .ok_or_else(|| anyhow!("entity not found"))?;
                room_actor.set_description(description.replace('_', " "));
                Ok(format!("updated description for {room}"))
            }

            "delete" | "del" | "recycle" => {
                let Some(entity) = parts.next() else {
                    return Err(anyhow!("usage: delete <entity>"));
                };
                self.recycle_entity(caller, entity)?;
                Ok(format!("recycled {entity}"))
            }
            "ctx" => {
                let Some(room) = parts.next() else {
                    return Err(anyhow!("usage: ctx <room>"));
                };
                let room_actor = self
                    .entity_mut(room)
                    .ok_or_else(|| anyhow!("entity not found"))?;
                let ctx = room_actor.ctx_view();
                let yaml = serde_yaml::to_string(&ctx)
                    .map_err(|error| anyhow!("serialising room ctx: {error}"))?;
                Ok(yaml)
            }
            "enter" => {
                let Some(entity) = parts.next() else {
                    return Err(anyhow!("usage: enter <entity>"));
                };
                match self.enter_entity(caller, entity, "{}")? {
                    EnterResult::Joined => Ok(format!("entered {entity}")),
                    EnterResult::ConcourseGuide(guide) => Ok(guide),
                }
            }
            other => Err(anyhow!(
                "unknown #concourse command '{other}' (try: help, exits, dig, fill, exit, describe, delete, ctx, enter)"
            )),
        }
    }

    pub fn room_command(&mut self, caller: &str, fragment: &str, input: &str) -> Result<String> {
        let mut parts = input.split_whitespace();
        let command = parts
            .next()
            .unwrap_or("look")
            .trim_start_matches(':')
            .to_ascii_lowercase();

        let is_runtime_owner = self.is_owner(caller);
        if matches!(
            command.as_str(),
            "irc-connect" | "irc-disconnect" | "irc-auto-connect" | "owner"
        ) && !is_runtime_owner
        {
            return Err(anyhow!("only owners may do this"));
        }

        let room = self
            .entity_mut(fragment)
            .ok_or_else(|| anyhow!("entity not found"))?;

        match command.as_str() {
            "help" | "look" => {
                let exits = if room.exits.is_empty() {
                    "(no exits)".to_string()
                } else {
                    room.exits
                        .iter()
                        .map(|exit| format!("{} -> {}", exit.name, exit.target))
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                Ok(format!(
                    "{}\n{}\nExits:\n{exits}",
                    room.name(),
                    room.description()
                ))
            }
            "exits" => {
                if room.exits.is_empty() {
                    Ok("(no exits)".to_string())
                } else {
                    Ok(room
                        .exits
                        .iter()
                        .map(|exit| format!("{} -> {}", exit.name, exit.target))
                        .collect::<Vec<_>>()
                        .join("\n"))
                }
            }
            // Standard node getters (ma-node-v1): every node answers these
            // read-only questions so a foreign actor can describe it.
            "name?" => Ok(room.name().to_string()),
            "nick?" => Ok(room.name().to_string()),
            "description?" => Ok(room.description().to_string()),
            "kind?" => Ok("/ma/room/0.0.1".to_string()),
            "say" => room.say(caller).map(|_| String::new()),
            "emote" => room.emote(caller).map(|_| String::new()),
            "prop" => {
                let Some(key) = parts.next() else {
                    return Err(anyhow!("usage: :prop <key> [value]"));
                };
                let value = parts.collect::<Vec<_>>().join(" ");
                if value.is_empty() {
                    Ok(room.get_prop(key).unwrap_or("(unset)").to_string())
                } else {
                    if key == "owner" {
                        return Err(anyhow!("owner is a protected prop; use :owner <did>"));
                    }
                    if !(is_runtime_owner || room.owner() == Some(caller)) {
                        return Err(anyhow!("only the room owner may set props"));
                    }
                    room.set_prop(key, &value);
                    Ok(format!("{key} set"))
                }
            }
            "owner" => {
                let Some(did) = parts.next() else {
                    return Err(anyhow!("usage: :owner <did>"));
                };
                if parts.next().is_some() {
                    return Err(anyhow!("usage: :owner <did>"));
                }
                room.set_owner(Some(did));
                Ok(format!("owner set to {did}"))
            }
            "unlock" => {
                let secret = parts.collect::<Vec<_>>().join(" ");
                if !room.is_locked() {
                    return Ok("room is not locked".to_string());
                }
                if is_runtime_owner || room.owner() == Some(caller) {
                    room.unlock();
                    return Ok("unlocked".to_string());
                }
                if secret.is_empty() {
                    return Err(anyhow!("usage: :unlock <secret>"));
                }
                if secret == room.locked_secret() {
                    room.unlock();
                    Ok("unlocked".to_string())
                } else {
                    Err(anyhow!("wrong unlock secret"))
                }
            }
            "config" => {
                let mut lines = vec![
                    format!("name: {}", room.name()),
                    format!("owner: {}", room.owner().unwrap_or("(none)")),
                    format!(
                        "locked: {}",
                        if room.is_locked() { "yes" } else { "no" }
                    ),
                ];
                match room.irc.as_ref() {
                    Some(binding) => {
                        lines.push(format!(
                            "irc.server: {}",
                            if binding.server.is_empty() {
                                "(unset)"
                            } else {
                                binding.server.as_str()
                            }
                        ));
                        lines.push(format!(
                            "irc.channel: {}",
                            if binding.channel.is_empty() {
                                "(unset)"
                            } else {
                                binding.channel.as_str()
                            }
                        ));
                        lines.push(format!("irc.auto_connect: {}", binding.auto_connect));
                        lines.push(format!("irc.active: {}", room.irc_active));
                        if let Some(net) = binding.net.as_deref().filter(|value| !value.is_empty()) {
                            lines.push(format!("irc.net: {net}"));
                        }
                        if binding.pass.as_deref().is_some_and(|value| !value.is_empty()) {
                            lines.push("irc.pass: (set)".to_string());
                        }
                    }
                    None => {
                        lines.push("irc: (not configured)".to_string());
                        lines.push("irc.active: false".to_string());
                    }
                }
                Ok(lines.join("\n"))
            }
            "irc-server" => {
                let value = parts.collect::<Vec<_>>().join(" ");
                if value.is_empty() {
                    return Ok(room
                        .irc
                        .as_ref()
                        .map(|irc| irc.server.as_str())
                        .filter(|value| !value.is_empty())
                        .unwrap_or("(IRC server not set)")
                        .to_string());
                }
                validate_irc_server_url(&value)?;
                room.irc_config_mut().server = value.clone();
                Ok(format!("IRC server set to {value}"))
            }
            "irc-channel" => {
                let value = parts.collect::<Vec<_>>().join(" ");
                if value.is_empty() {
                    return Ok(room
                        .irc
                        .as_ref()
                        .map(|irc| irc.channel.as_str())
                        .filter(|value| !value.is_empty())
                        .unwrap_or("(IRC channel not set)")
                        .to_string());
                }
                if !value.starts_with('#') || value.len() == 1 {
                    return Err(anyhow!("usage: :irc-channel #<name>"));
                }
                room.irc_config_mut().channel = value.clone();
                Ok(format!("IRC channel set to {value}"))
            }
            "irc-auto-connect" => {
                let value = parts.next().unwrap_or("").to_ascii_lowercase();
                if parts.next().is_some() {
                    return Err(anyhow!("usage: :irc-auto-connect [on|off]"));
                }
                match value.as_str() {
                    "" => Ok(room
                        .irc
                        .as_ref()
                        .map(|irc| if irc.auto_connect { "on" } else { "off" })
                        .unwrap_or("off")
                        .to_string()),
                    "on" | "true" | "yes" => {
                        let binding = room.irc.as_ref().ok_or_else(|| {
                            anyhow!("set the IRC server and channel before :irc-auto-connect")
                        })?;
                        binding.validate_for_join()?;
                        if let Some(irc) = room.irc.as_mut() {
                            irc.auto_connect = true;
                        }
                        Ok("auto_connect on".to_string())
                    }
                    "off" | "false" | "no" => {
                        if let Some(irc) = room.irc.as_mut() {
                            irc.auto_connect = false;
                        }
                        Ok("auto_connect off".to_string())
                    }
                    _ => Err(anyhow!("usage: :irc-auto-connect [on|off]")),
                }
            }
            "irc-connect" => {
                let binding = room
                    .irc
                    .as_ref()
                    .ok_or_else(|| anyhow!("set the IRC server and channel before :irc-connect"))?
                    .clone();
                binding.validate_for_join()?;
                if let Some(irc) = room.irc.as_mut() {
                    irc.auto_connect = true;
                }
                room.irc_active = true;
                Ok(format!(
                    "connected {} on {}",
                    binding.channel, binding.server
                ))
            }
            "irc-disconnect" => {
                room.deactivate_irc();
                Ok(format!("disconnected {}", room.name()))
            }
            "leave" => {
                room.leave(caller);
                Ok(format!("left {}", room.name()))
            }
            other => Err(anyhow!(
                "unknown room command '{other}' (try: look, config, exits, say, emote, prop, owner, unlock, irc-server, irc-channel, irc-connect, irc-disconnect, irc-auto-connect, leave)"
            )),
        }
    }

    pub fn entity_mut(&mut self, name: &str) -> Option<&mut RoomActor> {
        self.resolve_entity_fragment(name)
            .ok()
            .and_then(|fragment| self.entities.get_mut(fragment.as_str()))
    }

    /// The room's activated binding plus every occupant, when the room is
    /// currently bound to its channel.
    pub fn room_irc_joinable(
        &self,
        name: &str,
    ) -> Option<(String, IrcBinding, Vec<PresenceRecord>)> {
        let fragment = self.resolve_entity_fragment(name).ok()?;
        let room = self.entities.get(&fragment)?;
        let binding = room.joinable_binding()?.clone();
        let presence = room.presence.values().cloned().collect();
        Some((fragment, binding, presence))
    }

    /// Whether `did` has a live channel session in the room.
    pub fn room_irc_has_mirror(&self, name: &str, did: &str) -> bool {
        let Ok(fragment) = self.resolve_entity_fragment(name) else {
            return false;
        };
        self.entities
            .get(&fragment)
            .is_some_and(|room| room.irc_active && room.irc_has_mirror(did))
    }

    /// The room's configured channel name, if any.
    pub fn room_irc_channel(&self, name: &str) -> Option<String> {
        let fragment = self.resolve_entity_fragment(name).ok()?;
        self.entities
            .get(&fragment)
            .and_then(|room| room.irc.as_ref())
            .map(|binding| binding.channel.clone())
    }

    /// Public fragment lookup for bridge cleanup on room deletion.
    pub fn fragment_for(&self, name: &str) -> Option<String> {
        self.resolve_entity_fragment(name).ok()
    }

    pub fn has_room(&self, fragment: &str) -> bool {
        self.entities.contains_key(fragment)
    }

    /// Resolve a destination to a full DID-URL. Foreign DID-URLs pass
    /// through; local room fragments/labels are resolved against this
    /// runtime. Everything emitted on the wire is a full DID-URL.
    pub fn room_url(&self, runtime_did: &str, target: &str) -> Option<String> {
        if target.starts_with("did:") {
            Some(target.to_string())
        } else {
            self.resolve_entity_fragment(target)
                .ok()
                .map(|fragment| format!("{runtime_did}{fragment}"))
        }
    }

    /// Find the room that owns a locally addressable exit fragment.
    pub fn find_exit(&self, fragment: &str) -> Option<(&str, &RoomExit)> {
        self.entities.values().find_map(|room| {
            room.exits
                .iter()
                .find(|exit| {
                    exit.passage_fragment() == fragment && exit.is_local_passage(&self.runtime_did)
                })
                .map(|exit| (room.fragment.as_str(), exit))
        })
    }

    /// Minimal `:traverse`. An unresolvable or empty target keeps the
    /// traveller in the source room; every address in the reply is a full
    /// DID-URL.
    pub fn exit_traverse(
        &self,
        exit_fragment: &str,
        caller: &str,
        did: Option<&str>,
        runtime_did: &str,
    ) -> Result<TraverseReply> {
        let (owner_fragment, exit) = self
            .find_exit(exit_fragment)
            .ok_or_else(|| anyhow!("exit not found"))?;
        let did = did.unwrap_or(caller).to_string();
        let direction = exit.name.clone();
        let exit_actor = exit.passage_url.clone();
        let (parent, text) = match self.room_url(runtime_did, &exit.target) {
            Some(url) => (url, format!("You go {direction}.")),
            None => (
                format!("{runtime_did}{owner_fragment}"),
                "This exit leads nowhere.".to_string(),
            ),
        };
        Ok(TraverseReply {
            did,
            parent,
            text,
            exit: exit_actor,
            direction,
        })
    }

    /// Snapshot for wire-level ctx assembly.
    pub fn room_snapshot(&self, name_or_label: &str) -> Option<RoomSnapshot> {
        let fragment = self.resolve_entity_fragment(name_or_label).ok()?;
        let room = self.entities.get(&fragment)?;
        Some(RoomSnapshot {
            fragment: room.fragment.clone(),
            label: room.label.clone(),
            name: room.name().to_string(),
            description: room.description().to_string(),
            owner: room.owner().map(str::to_string),
            locked: room.get_prop("locked").map(str::to_string),
            presence: room.presence.values().cloned().collect(),
            children: {
                let mut children = room.children.values().cloned().collect::<Vec<_>>();
                children.sort_by(|left, right| left.did.cmp(&right.did));
                children
            },
            exits: room.exits.clone(),
            rev: room.room_rev,
            irc_occupants: room.irc_occupant_nicks(),
        })
    }

    pub fn entities(&self) -> impl Iterator<Item = &str> {
        self.entities.keys().map(String::as_str)
    }

    pub fn room_graph_snapshot(&self) -> RoomGraphSnapshot {
        let mut rooms = self
            .entities
            .values()
            .map(|room| RoomGraphNode {
                fragment: room.fragment.clone(),
                label: room.label.clone(),
                description: room.description().to_string(),
                exits: room.exits.clone(),
                irc: room.irc.clone(),
                presence_count: room.presence.len(),
                is_concourse: room.fragment == CONCOURSE_ROOM,
            })
            .collect::<Vec<_>>();
        rooms.sort_by(|left, right| left.label.cmp(&right.label));
        RoomGraphSnapshot { rooms }
    }

    fn resolve_entity_fragment(&self, name_or_label: &str) -> Result<String> {
        if self.entities.contains_key(name_or_label) {
            return Ok(name_or_label.to_string());
        }
        if let Some(fragment) = self.labels.get(name_or_label) {
            return Ok(fragment.clone());
        }
        // Labels are stored plain ("lounge"); accept the legacy "#lounge"
        // spelling for internal command arguments.
        if let Some(stripped) = name_or_label.strip_prefix('#') {
            if let Some(fragment) = self.labels.get(stripped) {
                return Ok(fragment.clone());
            }
        }
        Err(anyhow!("entity not found"))
    }
}
