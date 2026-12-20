# ma-irc

`ma-irc` is a separate runtime prototype focused on IRC-backed room actors.

## Quick connect

1. Start runtime:

```sh
cargo run -- --config ./config.yaml
```

2. Verify runtime is up:

```sh
curl -s http://127.0.0.1:5667/status.json
```

3. Use concourse command endpoint:

```sh
curl -s -X POST http://127.0.0.1:5667/concourse/cmd \
  -H 'content-type: application/json' \
  -d '{"from":"did:ma:owner","command":"dig north to hub"}'
```

4. Fetch full room graph in one call:

```sh
curl -s http://127.0.0.1:5667/concourse/state
```

The HTTP endpoint includes permissive CORS headers (`OPTIONS`, `GET`, `POST`) so browser clients can call it directly in prototype setups.

## Scope in this prototype

- Speaks the lambda-ma world profile for `#root`, rooms, and passages:
  - `#root` answers `:ctx?` with the runtime ctx (`runtime`, `root`, `rev`,
    `entrance`), `:register`, `:enter <entry-ctx>` → `[:entrance, <room>]` or
    `[:deny, reason]`, and `:prop start <did-url>`.
  - Rooms keep one authoritative `children` map with `h00man` presence and
    answer `:look` (room ctx with `children` and `exits`), direct `:enter`,
    `:leave`, `:prop`, `:owner`/`:owner?`/`:claim`, `:name?`/`:nick?`/
    `:description?`/`:kind?`, `:who?`, `:occupants?`, `:things?`, `:exits?`,
    `:children?`, `:say`, `:emote`, and `:narrate`.
  - `:dig <direction> [to <room-or-room-url>] [back <direction>]` creates a
    `#passage-…` actor and destination room, registers the room `exits` map
    entries, and broadcasts `[:event, :dig, <child-ctx>, <direction>]`.
    `:dig <passage-did-url> <name...>` rebinds an existing passage under a new
    local exit name without broadcasting `:dig`.
  - Passages answer `:ends?`, `:endpoint`, `:lock`/`:unlock`/`:locked?`,
    `:message`, `:look`, and `:traverse`.
  - Attested (no-house) traversal uses ML-DSA-65 COSE_Sign1 statements for the
    traveller intent, source attestation, passage approval, and destination
    commit; `:enter <approval>` commits presence and returns `[:ok, <commit>]`,
    while a verified commit causes the passage to remove the traveller from
    the source room and relay `[:child, <ctx>, <commit>]` to them.
  - `:exit` registers an existing passage and `:fill` removes/ends it.
  - `:recycle` on any room or passage DID-URL removes that entity (owner or
    runtime owner) and clears exits and passage endpoints that referenced it.
- Uses `ma-core` ACL semantics for transport-level allow/deny checks.
- Creates a default `#concourse` room on startup and bootstraps root's `start`
  prop to `did:ma:<runtime>#concourse` when unset.
- Supports per-room entry policy:
  - `allow: true|false`
  - `allow_dids: []`
  - `deny_dids: []`
- Rooms store props (`name`, `description`, `owner`, `locked`, …) plus `exits`,
  presence, and an optional IRC binding. They also accept movable children
  (things, containers, agents, triggers) via `:drop`/`:parent`, keep them in
  `:look` / `:things?`, and persist them in the root manifest.

House (`#house`), destination redirects, and passage recovery records
(`:traversal?` / `:resume`) are not implemented yet. This is a bootstrap
codebase, not yet a full IRC transport implementation.

## Runtime-first workflow

The runtime starts first. Afterwards, room/entity operations are expected from
inside the space via `#concourse` commands in ma-operator, not via CLI flags.

## Configuration

Generate the ma-core config and encrypted secret bundle before first use:

```sh
cargo run -- --gen-headless-config
```

On Linux this writes `~/.config/ma/irc.yaml` and
`~/.config/ma/irc.bin`, both with mode `0600`. The YAML path can be overridden
with `--config`, but key material remains in the encrypted bundle selected by
ma-core. `config.example.yaml` documents the IRC-specific settings that may be
added to the generated config.

Default slug is `irc`.
Default status bind is `127.0.0.1:5667`.

Runtime DID is never a placeholder. The runtime loads the ma-core
`SecretBundle` and derives a real `did:ma:<ipns>` from its IPNS key. The bundle
also supplies distinct iroh, signing, and encryption keys.

At startup, `ma-irc` publishes its own DID document via ma-core and Kubo/IPNS.
It also persists its root (the rooms, their exits and props) as a single
DAG-CBOR manifest: published periodically and on graceful shutdown, with the
new CID pinned, the previous CID unpinned, and `root_cid` written back to
`config.yaml`. On the next startup the root is restored from that CID.
Legacy `#exit-…` exits from older manifests are upgraded to one-way
`#passage-…` actors on restore so existing rooms stay traversable.
The room's IRC binding (server, channel, `auto_connect`) is persisted too;
transient state (presence, active IRC sessions, channel occupants) is kept in
memory only.

Relevant config keys:

- `kubo_rpc_url` (default `http://127.0.0.1:5001`)
- `status_bind` (default `127.0.0.1:5667`)
- `owners`
- `acl_file`
- `root_publish_interval_secs` (default `300`) — how often the root manifest
  is republished while the runtime is running

## Status endpoint

By default, `ma-irc` runs a local status endpoint and exposes `GET /status.json`.

```sh
curl -s http://127.0.0.1:5667/status.json
```

Concourse room helpers are exposed for runtime-internal command dispatch:

```sh
curl -s http://127.0.0.1:5667/concourse/help
curl -s -X POST http://127.0.0.1:5667/concourse/cmd \
  -H 'content-type: application/json' \
  -d '{"from":"did:ma:owner","command":"dig north to my_room"}'
curl -s -X POST http://127.0.0.1:5667/concourse/cmd \
  -H 'content-type: application/json' \
  -d '{"from":"did:ma:owner","command":"exits"}'
curl -s http://127.0.0.1:5667/concourse/state
```

One-shot CLI runs can skip hosting with:

```sh
cargo run -- --config ./config.yaml --no-status-server
```

## Run

```sh
cargo run -- --config ./config.yaml
```

Generate config headlessly (ma-runtime style):

```sh
cargo run -- --gen-headless-config
```

After startup, connect from ma-operator and enter `#concourse`.
Use lambda-ma room commands there, for example:

- `:dig north to my_room`
- `:dig portal to did:ma:other#room-x`
- `:fill north`
- `:exits?`
- `:look`

`dig <direction> [to <room-or-did-url>] [back <direction>]` creates a passage
(and a new private destination room when `to` names one that does not exist).
The room's `exits` map points the local direction name at the passage DID-URL;
`:fill <direction>` removes the local exit and ends the passage. `:exit <name>
<passage-did-url>` registers an existing passage, and `dig <passage-did-url>
<name...>` rebinds an existing passage under a new local name, dropping the
previous local name for that passage (one local name per passage per room).
A room can be bound to one IRC channel; the channel is then the
room, not a single relay persona:

- `:irc-server irc://127.0.0.1:6667` and `:irc-channel #bar` configure the room's
  channel binding (once). The server is a URL: `irc://` for plaintext TCP
  (default port 6667) and `ircs://` for TLS (default port 6697). TLS verifies
  the server certificate against the Mozilla root store, so a self-signed
  `ircs://` server will be rejected.
- `:irc-connect` is the runtime-owner-controlled on/off switch: it activates
  the binding, persists `auto_connect: true` on the room's IRC binding, and
  joins every occupant already in the room. Entry into a connected room is
  itself the join: if the IRC server will not accept the occupant's nick, the
  entry is denied and the occupant is told so with a room `:say`.
- `:irc-disconnect` turns the switch off, persists `auto_connect: false`, and
  disconnects every session.
- On startup, a room whose persisted binding has `auto_connect: true` is
  activated again, so the first occupant to enter joins the channel
  automatically.
- `:irc-auto-connect [on|off]` is the explicit owner-only control for that
  persisted flag: with no argument it reports `on`/`off`; `on` requires the
  server and channel to be set and does not connect the current session;
  `off` only disables reconnection at startup. `:irc-connect` still sets
  `auto_connect: true`, and `:irc-disconnect` sets `auto_connect: false`.

While connected, `:say`/`:emote` go to the IRC channel under the caller's own
nick, and channel speech from both ma actors and IRC users is broadcast back
to the room's ma actors. While disconnected the room is an ordinary ma room:
`:say`/`:emote` are broadcast normally to the room's ma actors.

Channel speech (`PRIVMSG` / `CTCP ACTION`) is repeated into the room as
`:say` / `:emote` events. Every nick on the channel appears as a room occupant:
ma occupants are trusted presences, while IRC-only users are rendered as
untrusted *fake* actors (`did:ma:<rt>#irc-<nick>`). That fake list is not a set
of ma entities — it is room state, kept current by channel JOIN/PART/QUIT/NICK
events and reconciled periodically with `NAMES`.

The repository's `irc.zscheme` provides matching local Scheme words. Publish it
and print the Operator fetch command with:

```sh
make z-cid
# .z.irc!fetch /ipfs/<cid>
```

After loading it into Operator's session environment, Scheme code can use:

```scheme
(irc-config "irc://127.0.0.1:6667" "#bar")
(irc-connect)
(irc-say "hello")
(irc-disconnect)
```

`irc-say` forwards to the room's ordinary `say` verb, which routes to the IRC
channel while connected and broadcasts normally otherwise.

The library targets `.my.ctx.room`; it does not send IRC configuration to
`#concourse` and it is not loaded automatically by Operator.

### Room props and ownership

Rooms carry props (`name`, `description`, `owner`, `locked`, …) read and written
inside the room with:

- `:config` — show the room's configuration: name, owner, lock status, and
  the IRC binding (`server`, `channel`, `auto_connect`, `active`; a password is
  only reported as `(set)`). Set `auto_connect` with `:irc-auto-connect on|off`
  (owner only).
- `:prop <key>` — read a prop's value.
- `:prop <key> <value>` — set a prop (the room owner or a runtime owner).
- `:owner <did>` — set the room's own owner (runtime owners only).
- `:claim [secret]` — claim an unowned room, or present its recovery secret.
  Runtime owners listed under `owners` may also reclaim a room whose recorded
  owner is stale; `:owner <did>` assigns it to someone else.
- `:prop locked <secret>` — lock the room (owner only). While locked, entry is
  denied; `:unlock <secret>` unlocks it again, and an owner may unlock without
  presenting the secret.

The room's `owner` defaults to the runtime owner who dug it. Only a room's
owner can `dig` further rooms from inside it, so ownership is the way a room
admin hands out the ability to create more rooms. The first rooms must still be
dug from `#concourse` by a runtime owner.

Notes:

- Dug rooms are born with kind-prefixed fragments per the lambda-ma
  reference (`did:ma:<rt>#room-…`), passages as `did:ma:<rt>#passage-…`, and
  every ctx address on the wire is a full DID-URL. Rooms are labelled by the
  plain name given to `dig` — no IRC-channel `#` prefix.
- Users discover and navigate via exits from `#concourse`.

Check transport ACL decision:

```sh
cargo run -- --config ./config.example.yaml --acl-check-did did:ma:anyone --acl-check-cap rpc
```

## Design notes

- Keep runtime-specific IRC logic in this repository.
- Keep shared identity/message/ACL logic in `ma-core`.
- Keep `rust-ma-runtime` unchanged.
