# cavchat-p2p engine API

The engine gives CavCode (host) and the CavChat apps (client) authenticated
byte streams between devices of one CavChat account. It implements the iroh
parts of the direct-connections contract, `docs/DIRECT.md` in
`Bit-Lake-Lab/cavchat-cloud`: §4 (iroh path), §5.1 (identities and local
endpoints), §5.2 (certificate checks), §5.3 (discovery) and §5.4 (local
session), under the security model of §1.

The session protocol on top of a stream (preamble `CVP1`, frames, keys,
`path.auth`, switching, `path.info`, keepalive) is the caller's: the engine
hands over a stream only once the peer is who it must be, and never looks
inside it.

Contents: [Changes in 0.2.0](#changes-in-020) · [Surfaces](#surfaces) ·
[Commands](#commands) · [Events](#events) · [Errors](#errors) ·
[Streams and back-pressure](#streams-and-back-pressure) ·
[Admission and floods](#admission-and-floods) · [Limits](#limits) ·
[Sidecar](#sidecar) · [C ABI](#c-abi) · [JNI](#jni) ·
[iOS linking](#ios-linking) · [Mapping to DIRECT.md](#mapping-to-directmd) ·
[Logging](#logging)

## Changes in 0.2.0

The security review's hardening and the §5 redesign of DIRECT.md
(cavchat-cloud #25). The command names and their framing are unchanged;
what callers must know:

- **Local sessions run on separate endpoints.** The device key never shows
  on the local network. A host opens a *local endpoint* with a new Ed25519
  key and a new port every epoch (one hour, §5.1) and advertises that; the
  path endpoint serves only `cavcode/path/1` and is never advertised. A
  client dials local sessions from an ephemeral local endpoint of its own.
  - `dial_local.endpoint_id` is the host's **local endpoint id**, as
    `peer_found` gives it (not the host's device endpoint id).
  - `dial_local.addrs` must be private addresses (`INVALID_ARGS`
    otherwise).
  - A local stream's `endpoint_id` is the peer's local endpoint id; who the
    peer is comes from `peer` (its verified certificate).
  - `status.local.endpoints` lists the local endpoints.
- **`path.cert` carries `bind`** (§5.4): an Ed25519 signature by the device
  key over the TLS exporter of the connection. The certificate's `key` is no
  longer compared with the connection's endpoint id. 0.1.0 peers cannot
  open local sessions with 0.2.0 peers.
- **The host offers `cavcode/path/1` only while an offer is open** (an
  unexpired `allow` entry). With none, a handshake fails before the host's
  certificate is sent. Existing connections are not affected.
- **Discovery**: random instance names and host names (`cc-` and 16 hex
  digits) per host and epoch, instead of names derived from the account; the
  record's `endpoint_id` and SRV port are the local endpoint's.
  `advertise_start` also returns `endpoint_id`. `peer_lost` also comes when a
  record is replaced by one naming another endpoint.
- **`disallow`** takes `close_open: true` to close the streams of what it
  removes; the reply adds `closed`.
- **`local_config`** reply's `closed` counts the sessions that no longer pass
  against the new certificate (renewal into another account or authority).
- **`rejected`**: `endpoint_id` is null when the attempt was refused before
  the handshake; new reasons `busy`, `not_private`, `bad_bind`, `protocol`;
  at most 20 per second, the rest counted in the new event
  `rejected_suppressed`.
- **Local failures are throttled per source address** (IPv4 address or IPv6
  /64), not per endpoint key.
- **Close codes** on local failures: 2 certificate, 3 revoked, 4 expired, 7
  timeout. New `stream_closed` reasons `disallowed`, `certificate`.
- **Sidecar**: `write` and `finish` go to per-stream queues; a write past the
  budget gets `BUSY` at once instead of blocking stdin.
- **`ccp_engine_free`** is safe while other threads use the engine.
- **Relays** must be `https://` in release builds (`http://` only in debug
  builds, for local test relays).
- **Logs**: the network crates log at `warn` unless `CCP_LOG` names them.

## Surfaces

One engine, three ways in. All take the same JSON commands and give the same
JSON events.

| Surface | Who | Built as |
| --- | --- | --- |
| Sidecar `cavchat-p2p` | CavCode, CavChat desktop | `crates/ccp-sidecar`, JSON lines on stdio |
| C ABI `ccp.h` | CavChat iOS (Kotlin/Native cinterop) | `crates/ccp-ffi`, static library, pre-linked |
| JNI `CcpNative` | CavChat Android | `crates/ccp-ffi --features jni`, `libccp_ffi.so` |

An engine has one role and two kinds of iroh endpoint:

- the **path endpoint**, with the device's Ed25519 key (§5.1), the one in
  offers (`addr`) and in `endpoint_id` of `start` and `status`;
- **local endpoints**, one per epoch, each with a fresh key, no relays, and
  only `cavcode/local/1`. They exist while local sessions are configured
  (`local_config`); a client opens one when it first dials a local session.

Roles:

- **host** (CavCode): the path endpoint accepts `cavcode/path/1` from
  allowlisted endpoints while an offer is open; the local endpoint, with a
  certificate, accepts `cavcode/local/1` from private addresses; advertises
  the local endpoint on the local network.
- **client** (CavChat): accepts nothing on any endpoint; dials hosts; browses
  the local network.

### Threading

Every engine owns a tokio runtime (2 worker threads, `ccp-engine`).
Commands may be sent from any thread and run concurrently; they block the
calling thread until they finish (the sidecar orders them for its caller,
see [Sidecar](#sidecar)). Events come out of one queue: one thread polls it
(`ccp_next_event`, `nextEvent`, or the sidecar's stdout).

## Commands

A command is a method name and a JSON object of parameters. The reply is
`{"ok":true, …result}` or `{"ok":false,"code","message","reason"?}`.
Parameters not listed are ignored.

Encodings: endpoint ids are lowercase hex (64 characters, as iroh prints
them). Keys, proofs and certificates are base64url without padding, as in
DIRECT.md; inputs accept either base64 alphabet, padded or not. Durations are
milliseconds.

### Lifecycle

**`start`** — `{role, secret_key?, relays?, no_relays?, port?}`

- `role`: `"host"` or `"client"`.
- `secret_key`: the device's iroh secret key, 32 bytes (§5.1). Absent: a new
  key is generated and returned once in the reply; the caller stores it
  (Keystore, Keychain, a user-only file) and passes it on every later start.
  The engine wipes its copies of the parameter after the command.
- `relays`: up to 8 `https://` iroh relay URLs (the channel's `iroh_relays`,
  §2.1). Absent or empty: iroh's default relays. `http://` is accepted only
  by debug builds (local test relays).
- `no_relays`: `true` for no relays at all (direct addresses only).
- `port` (host): the path endpoint's UDP port for both IPv4 and IPv6; 0 or
  absent picks a free one. If the port is taken another one is picked. Local
  endpoints always take a free port of their own.

Reply `{endpoint_id, role, port, secret_key?}`. `ALREADY_STARTED` if
started, `BIND_FAILED` if no socket could be opened.

**`shutdown`** — `{}`. Closes every stream (`stream_closed` with
`reason: "shutdown"`, peers see code 5), stops discovery and closes every
endpoint. `start` may follow. Freeing an engine (`ccp_engine_free`,
`destroy`, stdin closing) does this too.

**`status`** — `{}`. Reply `{started, endpoint_id, relay_url, direct_addrs,
role, port, streams, allowlist, local, advertising, browsing, incoming}`;
before `start` just `{started: false}`.

- `local`: `{configured: false, endpoints}` or `{configured: true, acct, dev,
  sid, exp, discovery, revoked, endpoints}` (`revoked` is the length of the
  list). `endpoints` lists the local endpoints, current first:
  `[{endpoint_id, port, epoch, accepting}]`. A replaced host endpoint stays
  listed with `accepting: false` until its last session ends; a client's
  endpoint is always `accepting: false`.
- `advertising`: the instance name or null.
- `incoming`: counters of connection attempts on all endpoints since
  `start`, `{accepted, retried, refused, ignored, handshakes}`
  (`handshakes`: in progress now). See
  [Admission and floods](#admission-and-floods).

**`addr`** — `{wait_ms?}` (≤ 30000). The path endpoint's address for an
offer (§4.2): `{endpoint_id, relay_url, direct_addrs}`. With `wait_ms` it
first waits, up to that long, for a relay connection and the local
addresses. `direct_addrs` are `ip:port` strings, sorted.

**`network_changed`** — `{}`. Tells iroh the network changed (mobile apps on
connectivity changes) so it re-probes paths at once.

**`cert_proof`** — `{session_id}`. The proof of possession for
`POST /v1/remote/certificate` (§5.2), signed with the device key:
`{public_key, role, proof}` — the request body as is.

### Path (§4)

**`allow`** (host) — `{endpoint_id, offer, channel?, expires_in_ms?}`.
Admits `endpoint_id` on `cavcode/path/1` for this offer: the endpoint a
client announced in `path.hello` when the host made the offer.
`expires_in_ms` defaults to 60000 (the offer's lifetime) and is capped at
300000. The same endpoint and offer again replaces the entry. Reply
`{entries}`. `offer` and `channel` are opaque strings (1–128 characters)
that the engine only compares; they never appear in logs.

**`disallow`** (host) — one of `{offer}`, `{channel}`, `{endpoint_id}`,
`{all: true}`, plus `close_open?`. Removes entries: when the offer was used
(one verified connection, §1.4), when the channel closed, when the host
stops. With `close_open: true` it also closes the open path streams that
were admitted only through the removed entries (`reason: "disallowed"`,
peers see code 1); without it, open streams go on. Reply
`{removed, entries, closed}`. Entries also leave on expiry.

The host's path endpoint offers the ALPN `cavcode/path/1` only while the
allowlist has an unexpired entry, and no ALPN at all otherwise: a handshake
then fails in the TLS ClientHello (`no_application_protocol`, QUIC
transport error 0x178) before the host's certificate is sent, so nobody
learns the device key by knocking. The ALPN goes on with `allow` and off
with `disallow` at once, and within a second of the last entry expiring;
connections already open are not affected.

While an offer is open, the gate checks the allowlist in iroh's handshake
hooks: a connection from an endpoint without an unexpired entry is closed
right after the TLS handshake (code 1) and never reaches the caller; the host
gets a `rejected` event. Attempts that come through a relay name their
endpoint, and a stranger's is refused before any handshake work. After the
handshake the entry is checked again, under the stream table's lock, when the
client opens its stream. The stream's `offers` lists the offers the endpoint
was admitted for; the caller checks the preamble's offer against it (§4.3
step 2).

**`dial_path`** (client) — `{endpoint_id, relay_url?, direct_addrs?, timeout_ms?, tag?}`.
Connects to the offer's endpoint with its hints (at least one), opens the
stream and returns its description (see `stream_opened`) when the
connection is up. `timeout_ms` defaults to 10000, at most 30000. `tag` is an
opaque string echoed in the stream's events, for routing. Only the endpoint
dialed can complete the handshake (iroh TLS proves the endpoint key).
Errors: `UNREACHABLE`, `TIMEOUT`, `LIMIT`, `WRONG_ROLE`. A host that does not
admit the endpoint fails the handshake (no open offer) or closes the
connection with code 1: the dial fails, or the stream closes at once with
`code: 1`. `relay_url` must be `https://` in release builds.

QUIC opens the stream on the host only when the client first writes: write
the preamble right after the dial.

### Local sessions (§5)

**`local_config`** — `{certificate, authorities, revoked?, discovery_key?}`.

- `certificate`: this device's certificate (§5.2). It is checked as a peer
  would check it: pinned authority, signature, version, validity, role equal
  to the engine's, `key` equal to the device key (the path endpoint's id).
- `authorities`: the pinned authorities, `[{kid, public_key}]` (65-byte
  uncompressed P-256 points), at most 8. Production builds pass their pinned
  list, never the API's answer (§5.2 "Trust anchors").
- `revoked`: session ids (`GET /v1/remote/revocations`), at most 4096.
- `discovery_key`: 32 bytes, for discovery (§5.3). Wiped from the
  parameters after the command.

Reply `{acct, dev, sid, role, exp, closed}`. A host opens its local endpoint
for this epoch and starts accepting `cavcode/local/1`. Calling it again
replaces everything (renewal); open local sessions are checked again against
the new identity (account, authorities, revocations) and those that no
longer pass close (`reason: "certificate"`, peers see code 2); `closed`
counts them. Errors: `CERT_INVALID` with `reason` (one of the certificate
reasons below), `INVALID_ARGS`.

**`set_revoked`** — `{revoked}`. Replaces the revocation list and checks the
open local sessions again: those whose peer's `sid` is listed close
(`reason: "revoked"`, peers see code 3). Reply `{closed}`. Hosts call it
every 10 minutes while online; clients before a local session (§5.2).

**`local_clear`** — `{}`. Sign-out: forgets certificate, authorities, list and
discovery key, stops advertising and browsing, closes local sessions
(`reason: "cleared"`, peers see code 3) and every local endpoint. Reply
`{closed}`.

**`dial_local`** (client) — `{endpoint_id, addrs, timeout_ms?, tag?}`.
`endpoint_id` is the host's local endpoint id and `addrs` its addresses
(`ip:port`, 1–16, private only), both from `peer_found`. Connects from the
client's local endpoint without relays, runs the certificate exchange of
§5.4 step 3 and returns the stream's description with `peer` (the host's
verified certificate fields). `timeout_ms` defaults to 5000. Errors:
`INVALID_ARGS` (a public address), `NOT_CONFIGURED` (no `local_config`),
`CERT_INVALID` with `reason` (the host's certificate or bind failed),
`UNREACHABLE` (also when the host refused ours: it closes the connection),
`TIMEOUT`.

The exchange (both sides, inside the engine):

1. Both sides compute X = TLS exporter of the connection (label
   `EXPORTER-cavcode-local/1`, empty context, 32 bytes). Both get the same X
   on one connection, and a different one on any other.
2. The client opens the stream and writes
   `{"t":"path.cert","v":1,"cert":"…","bind":"…"}`, where `bind` =
   Ed25519 signature by the device key over
   `"cavcode-local/1 bind " || role || 0x00 || X` (role `client`).
3. The host checks the certificate (pinned authority, signature, role
   `client`, same `acct`, valid now, not revoked) and then `bind` with the
   certificate's `key`; then answers with its own (role `host`), which the
   client checks the same way.

Each message is `length (u32 big-endian) || UTF-8 JSON` (at most 16 KiB
here), as on the rest of the local path (§5.4 step 5). 5 s for the whole
exchange. After it the stream is the caller's: `path.info` both ways comes
next, with the same framing. A `path.cert` captured on one connection is
useless on another: its `bind` does not verify there.

A host's local endpoint takes connections only from private source
addresses (the same ranges as `network: private`; anything else is dropped
without an answer), and only if every path of the connection is private.
Privacy is checked at admission: iroh may later add other paths to an open
session, which does not close it.

Certificate reasons: `malformed`, `unknown_authority`, `bad_signature`,
`version`, `not_valid_now`, `wrong_role`, `wrong_account`, `bad_key`,
`wrong_key` (own certificate only), `revoked`, `bad_bind`. The exchange adds
`io`, `protocol` (malformed message, or no `bind`) and `timeout`. Close codes
of a refused exchange: 3 `revoked`, 4 `not_valid_now`, 7 `timeout`, 2 the
rest.

A host closes a local session when its peer's certificate expires (checked
every second, `reason: "expired"`, code 4), and on `set_revoked`,
`local_config` and `local_clear`.

**Rotation** (§5.1): at each new epoch the host opens a new local endpoint
(new key, new port) and advertises it. The old one keeps accepting for 5
minutes (clients that read the old record), then accepts nothing new and
closes once its last session ends; its sessions go on. A client opens a new
local endpoint per epoch the same way.

### Discovery (§5.3)

**`advertise_start`** (host) — `{name?, dev}`. Advertises `_cavcode._udp`
for the current local endpoint: a random instance name and host name
(`cc-` and 16 hex digits, drawn per host and epoch), the SRV port of the
local endpoint, and the record `{name, dev, endpoint_id}` (name cut to 60
characters, `endpoint_id` = the local endpoint's id) sealed under this
epoch's key. Every epoch it withdraws the old record and registers the new
endpoint's under new names; on a name conflict it draws new names. Needs
`local_config` with `discovery_key` (`NOT_CONFIGURED`); `INTERNAL` if the
system has no randomness. Reply `{instance, port, endpoint_id}`. One `error`
event if the network refuses it.

**`advertise_stop`** — `{}`.

**`browse_start`** (client) — `{}`. Browses `_cavcode._udp`. Names mean
nothing: every record is opened with the keys of epochs − 1, 0 and + 1, and
those that open become `peer_found` (at most 32 records). Peers are keyed by
the record's endpoint id; `peer_lost` comes when the last record naming an
endpoint goes, expires, or is replaced by one naming another endpoint.
Only private addresses are reported. Needs `discovery_key`. Android: hold a
`WifiManager.MulticastLock` while browsing.

**`browse_stop`** — `{}`. Stops and forgets what was found.

**`discovery_feed`** — `{instance, txt, addrs, port}`. For iOS, which browses
with `NWBrowser` (raw multicast needs an entitlement): hand each resolved
record in, whatever its name. `txt` is an object
(`{"v":"1","n":"…","n1":"…"}`) or a list of `"k=v"` strings; `addrs` are IPs
(or `ip:port`, then `port` may be 0); public ones are dropped. Reply
`{found}`: the peer, or null if the record does not open (another account,
another hour, broken: §5.3 "TXT strings"). New peers also come as
`peer_found`.

**`discovery_lost`** — `{instance}`. The record went away (iOS).

**`discovered`** — `{}`. `{peers: […]}`, the peers known now.

On iOS `advertise_*` and `browse_*` answer `DISCOVERY_UNAVAILABLE`: iOS is a
client and feeds records in.

### Streams

**`write`** — `{stream_id, data?}` plus the bytes (the C ABI/JNI blob, the
sidecar's `data`; `data` in the parameters as base64 also works). At most
2 MiB per write. Replies `{written}` once QUIC took the bytes. See
[back-pressure](#streams-and-back-pressure). Prefer `ccp_write` / `write`
over the JSON command on the C ABI and JNI.

**`finish`** — `{stream_id}`. Ends this direction after the queued writes; the
peer gets `stream_end`.

**`close`** — `{stream_id, code?}`. Closes the connection at once with `code`
(u32, default 0); queued bytes may be lost: `finish` first and let the peer
close for a graceful end. The peer sees `stream_closed` with
`reason: "peer_closed"` and the code.

**`stream_info`** — `{stream_id}`. The stream's description, path included.

## Events

Every event is a JSON object with `type`. Two lanes, so streams never lose an
event and control events never wait behind stream data:

- **control** (256 queued at most; when full, the oldest are kept and
  `events_dropped` reports how many were lost): `addr_changed`, `rejected`,
  `rejected_suppressed`, `peer_found`, `peer_lost`, `error`,
  `events_dropped`.
- **stream** (ordered, never dropped, bounded by back-pressure):
  `stream_opened`, `stream_data`, `path_changed`, `stream_end`,
  `stream_closed`. Every stream's first event is `stream_opened` and its last
  `stream_closed`.

Control events come out first when both lanes have some.

| Event | Fields | When |
| --- | --- | --- |
| `addr_changed` | `endpoint_id, relay_url, direct_addrs` | the path endpoint's address changed (new offer material) |
| `rejected` | `endpoint_id (or null), alpn, reason` | the host refused a connection: `not_allowed`, `local_disabled`, `busy` (the source's or the endpoint's handshake slots are full), `not_private`, or a certificate/exchange reason. `endpoint_id` is null when refused before the handshake. Throttled sources and QUIC retries give no event. At most 20 per second |
| `rejected_suppressed` | `count` | `rejected` events not sent in the last second because of the rate limit |
| `peer_found` | `endpoint_id, name, dev, addrs` | a host of this account on this network, new or changed (`endpoint_id`: its local endpoint) |
| `peer_lost` | `endpoint_id` | it left, its records expired, or its record now names another endpoint |
| `error` | `code, message` | a background task failed (advertising) |
| `events_dropped` | `count` | control events lost to a full queue |
| `stream_opened` | the description: `stream_id, alpn ("path"/"local"), endpoint_id, dialed, path, network, rtt_ms, tag?, offers? (host, path), peer? (local: acct, dev, sid, role, exp)` | a stream is ready |
| `stream_data` | `stream_id` + bytes | bytes arrived, in order (≤ 64 KiB per event) |
| `path_changed` | `stream_id, path, network, rtt_ms` | the selected route changed |
| `stream_end` | `stream_id` | the peer finished its direction |
| `stream_closed` | `stream_id, reason, code?` | the stream is gone: `closed` (by us), `peer_closed` (+`code`), `lost` (timeout, reset), `shutdown`, `revoked`, `expired`, `cleared`, `certificate` (no longer passes after `local_config`), `disallowed` (`disallow` with `close_open`) |

On a local stream `endpoint_id` is the peer's local endpoint id (it changes
every epoch); the peer's identity is `peer`.

**Path reporting** (§4.3 step 3, §3.9): `path` is `direct` (the selected QUIC
path is an IP path), `relay` (through an iroh relay) or `none`; `network` is
`private` (loopback, RFC 1918, link-local, CGNAT `100.64.0.0/10`, ULA
`fc00::/7`, IPv6 link-local `fe80::/10` and the deprecated site-local
`fec0::/10`, which Android emulators use; IPv4-mapped IPv6 as its IPv4) or
`public`, for direct paths only (null on a relay); `rtt_ms` is iroh's
estimate. The caller moves traffic to the iroh path only while `path` is
`direct` and goes back to the relay after 10 s on `relay`.

**Close codes** a peer sees: 0 normal, 1 not allowed, 2 certificate, 3
revoked, 4 expired, 5 shutdown, 6 limit, 7 timeout; other values are the
caller's (`close` with `code`).

## Errors

| Code | Meaning |
| --- | --- |
| `INVALID_ARGS` | missing or malformed parameter |
| `UNKNOWN_METHOD` | no such command |
| `NOT_STARTED` | `start` first |
| `ALREADY_STARTED` | `shutdown` first |
| `BIND_FAILED` | no UDP socket |
| `WRONG_ROLE` | the command is for the other role |
| `NOT_CONFIGURED` | needs `local_config` (or its `discovery_key`) |
| `CERT_INVALID` | a certificate failed; `reason` says which check |
| `UNREACHABLE` | the connection failed or was refused |
| `TIMEOUT` | not connected in time |
| `LIMIT` | a bound was hit (streams, allowlist) |
| `NO_STREAM` | no such stream (or already closed) |
| `STREAM_CLOSED` | the stream closed before the operation finished |
| `TOO_LARGE` | a write over 2 MiB, a sidecar line over 4 MiB |
| `BUSY` | sidecar: too many bytes waiting for that stream; retry once an earlier write on it has replied |
| `DISCOVERY_UNAVAILABLE` | no multicast DNS here (iOS) |
| `SHUTDOWN` | the engine is shutting down |
| `INTERNAL` | a bug (a panic is caught and reported as this), or no system randomness |

Messages are for diagnostics and never contain content, keys, offers or IP
addresses.

## Streams and back-pressure

One bidirectional QUIC stream per connection, opened by the dialing side.

- **Sending**: each stream has a queue of 2 writes. `write` returns once QUIC
  accepted the bytes, and QUIC accepts only what the peer's flow-control
  window allows (2 MiB per stream, 4 MiB per connection). A peer that stops
  reading stops the writer. The sidecar adds a per-stream queue in front
  (see [Sidecar](#sidecar)).
- **Receiving**: `stream_data` events hold their bytes against a 4 MiB budget
  per engine until the caller takes (and drops) the event; when the budget is
  full the engine stops reading the streams, so QUIC stops the peer. A caller
  that stops polling events stops its peers, not its memory.

Nothing in the engine grows without bound: every queue, table and list has a
cap (below).

## Admission and floods

Every endpoint, of either role, takes every connection attempt off iroh's
queue at once and decides before any handshake work:

- **Clients** ignore every attempt (nothing is answered, nothing queued).
- **Hosts** count handshakes in progress per source (an IPv4 address, an
  IPv6 /64; an attempt through a relay is its endpoint) and per endpoint. An
  attempt whose source has not proved its address is answered with a QUIC
  Retry when its source is at its share or the endpoint is loaded (the
  client's QUIC answers it at once; a spoofed source never does); an attempt
  from a proved source past its share or the endpoint's budget is refused
  (`busy`).
  A handshake has 3 s (6 s through a relay). A half-open flood from one
  source holds at most that source's share and cannot keep others out.
- The local endpoint also drops attempts from public addresses and refuses
  throttled sources before the handshake.

`status.incoming` counts what happened: `accepted`, `retried`, `refused`,
`ignored`, and `handshakes` in progress.

iroh 1.4.1 has no setting for the number of attempts its endpoint queues
before the application takes them (`max_incoming`); draining every endpoint
continuously, as above, is what keeps that queue empty.

## Limits

| What | Limit |
| --- | --- |
| Streams | 64 per engine, 4 per remote endpoint |
| Write | 2 MiB per call, 2 queued per stream |
| Receive budget | 4 MiB of undelivered `stream_data` per engine |
| `stream_data` | ≤ 64 KiB per event |
| Allowlist | 256 entries, ≤ 300 s each (default 60 s) |
| Path handshakes (host) | 32 in progress, 4 per source, Retry above 8 for unproved sources; 3 s each (6 s via relay) |
| Local handshakes and exchanges (host) | 16 in progress, 4 per source; 3 s handshake, then 5 s for the exchange (§5.4) |
| Local failures | 10 in 60 s from one source refuse it for 60 s; 1024 sources tracked |
| Local endpoints | one per epoch; a replaced one accepts 5 more minutes, then closes when idle |
| `rejected` events | 20 per second, the rest counted in `rejected_suppressed` |
| Authorities / revoked sids | 8 / 4096 |
| Certificate | 4096 bytes |
| Discovery | 32 records, 8 addresses each; names ≤ 60 characters |
| Relays / direct addresses per dial | 8 / 16 |
| Dial timeout | default 10 s (local 5 s), at most 30 s |
| Control events queued | 256 |
| Sidecar line | 4 MiB |
| Sidecar writes waiting | 8 MiB per stream, 32 MiB in all |

## Sidecar

`cavchat-p2p` reads one JSON object per line on stdin and writes one per line
on stdout. stderr carries logs only, and only with `CCP_LOG` set (see
[Logging](#logging)). `cavchat-p2p --version` prints the version.

Command:

```json
{"id": 7, "method": "dial_path", "params": {"endpoint_id": "…", "relay_url": "https://…"}}
{"id": 8, "method": "write", "params": {"stream_id": 1}, "data": "<base64>"}
```

- `id`: any JSON value, echoed in the reply.
- `params`: an object (default `{}`).
- `data`: the bytes of `write`, **standard base64 with padding** (either
  alphabet is accepted).

Reply (has `id`):

```json
{"id": 7, "ok": true, "stream_id": 1, "alpn": "path", "path": "relay", …}
{"id": 8, "ok": false, "code": "NO_STREAM", "message": "…"}
```

Event (has `type`, never `id`):

```json
{"type": "stream_data", "stream_id": 1, "data": "<base64>"}
{"type": "peer_found", "endpoint_id": "…", "name": "…", "dev": "…", "addrs": ["192.168.0.62:51820"]}
```

- A line with `id` is a reply, any other line is an event.
- Commands run in stdin order (`start` then `allow` just works), except
  those that wait on the network — `dial_path`, `dial_local`, `addr`,
  `network_changed` — which run beside the others, so their replies may come
  later.
- `write` and `finish` go to their stream's queue before the next line is
  read: a stream's writes keep stdin order, `finish` comes after the writes
  before it, and a stream whose peer reads slowly holds back only its own
  queue. `write` replies once QUIC took the bytes. Each stream may have
  8 MiB waiting (32 MiB for all streams); a write past that is answered at
  once with `BUSY` and not queued: retry it after an earlier write on that
  stream has replied. A caller that keeps at most four 2 MiB writes
  unanswered per stream never sees `BUSY`.
- Events are taken only as fast as stdout is read.
- A line that is not a JSON object, or longer than 4 MiB, gets a reply with
  `id: null` (`INVALID_ARGS`, `TOO_LARGE`); the sidecar goes on.
- After `start` and `local_config` the sidecar wipes its copy of the line
  (the engine wipes the secrets in the parameters).
- When stdin closes the sidecar shuts the engine down (≤ 4 s) and exits 0.

## C ABI

`include/ccp.h`, generated by cbindgen (`scripts/build-all.sh`):

```c
CcpEngine *ccp_engine_new(void);
void       ccp_engine_free(CcpEngine *engine);
char      *ccp_request(CcpEngine *engine, const char *method, const char *json,
                       const uint8_t *blob, size_t blob_len);
char      *ccp_next_event(CcpEngine *engine, uint32_t timeout_ms,
                          uint8_t **blob, size_t *blob_len);
int64_t    ccp_write(CcpEngine *engine, uint64_t stream_id, const uint8_t *data, size_t len);
void       ccp_free_string(char *s);
void       ccp_free_bytes(uint8_t *ptr, size_t len);
const char *ccp_version(void);
```

- Every call except `ccp_version` and the frees blocks; call from background
  threads.
- `ccp_request` always returns a JSON string (free it). `json` may be NULL.
  The library wipes its copy of `start` parameters after the command.
- `ccp_next_event` returns NULL on timeout. The bytes of `stream_data` come
  out in `blob`/`blob_len` (free them with `ccp_free_bytes`).
- `ccp_write` returns the bytes written or `CCP_WRITE_NO_STREAM` (-1),
  `CCP_WRITE_CLOSED` (-2), `CCP_WRITE_TOO_LARGE` (-3), `CCP_WRITE_INVALID`
  (-4), `CCP_WRITE_INTERNAL` (-5).
- A `CcpEngine *` is an id in a registry, never dereferenced.
  `ccp_engine_free` shuts the engine down (≤ 5 s) and is safe while other
  threads still call it: their calls return (a waiting `ccp_next_event` when
  its wait ends) and later calls with the freed handle answer
  `INVALID_ARGS` / NULL / `CCP_WRITE_INVALID`; freeing it twice does nothing.
  No panic crosses the boundary.
- Link the static library with `CoreFoundation`, `Security` and
  `SystemConfiguration` on Apple platforms.

## JNI

`--features jni` exports `com.bitlakelab.cavchat.p2p.CcpNative`:

```kotlin
package com.bitlakelab.cavchat.p2p

object CcpNative {
    init { System.loadLibrary("ccp_ffi") }
    @JvmStatic external fun create(): Long
    @JvmStatic external fun destroy(h: Long)
    @JvmStatic external fun request(h: Long, method: String, json: String, blob: ByteArray?): String
    // u32 big-endian JSON length + UTF-8 JSON + the event's bytes; null when no event arrived.
    @JvmStatic external fun nextEvent(h: Long, timeoutMs: Int): ByteArray?
    // Bytes written, or a negative CCP_WRITE_* code.
    @JvmStatic external fun write(h: Long, streamId: Long, data: ByteArray): Long
}
```

Handles are registry ids (the same registry as the C ABI), not pointers:
`destroy` while another thread waits in `nextEvent` is safe (that thread
returns when its wait ends). `create` returns 0 if the runtime could not
start.

The library is built for `arm64-v8a`, `armeabi-v7a` and `x86_64` (API 24+).
The vendored `noq-udp` turns UDP GSO off on Android (some Wi-Fi drivers fail
every GSO send; see `vendor/noq-udp/VENDORED.md`).

## iOS linking

`libccp_ffi.a` for `ios-arm64` and `ios-simulator-arm64` is pre-linked:
`ld -r` merges the Rust static library into one object in which only the
`_ccp_*` functions are global, and `_rust_eh_personality` is global but
weak. So it links next to other Rust static libraries (two of them otherwise
collide on Rust's std symbols and personality routine). `build-all.sh`
fails if any other global symbol is left.

In the Kotlin/Native build, a `cinterop` def file:

```
headers = ccp.h
staticLibraries = libccp_ffi.a
libraryPaths.ios_arm64 = <dist>/mobile/ios/ios-arm64
libraryPaths.ios_simulator_arm64 = <dist>/mobile/ios/ios-simulator-arm64
linkerOpts = -framework CoreFoundation -framework Security -framework SystemConfiguration
```

iOS browses with `NWBrowser` (`_cavcode._udp` in `NSBonjourServices`, a
`NSLocalNetworkUsageDescription`) and calls `discovery_feed` /
`discovery_lost`.

## Mapping to DIRECT.md

| DIRECT.md | Engine |
| --- | --- |
| §1.3 iroh's hooks refuse unannounced endpoints | path ALPN only while an offer is open; gate in `before_connect`/`after_handshake`; `allow`, `disallow` |
| §1.4 offers short, single use | allowlist TTL 60 s (≤ 300 s); caller `disallow {offer}` once used |
| §1.6 certificates on both sides | `local_config`, exchange with `bind` inside `dial_local` / host accept |
| §1.7 discovery reveals nothing | random names per host and epoch, AES-256-GCM record naming an ephemeral endpoint |
| §1.8 revocation | `set_revoked`, expiry sweep, re-check on `local_config`, `local_clear` |
| §4.1 identity, ALPNs, relays | `start {secret_key, relays}`; `cavcode/path/1` on the path endpoint, `cavcode/local/1` on local endpoints |
| §4.2 offer `iroh` object | `addr` (`endpoint_id`, `relay_url`, `direct_addrs`) |
| §4.2 allowlist | `allow {endpoint_id, offer, channel}` |
| §4.3 step 1 dial with hints, one bidi stream | `dial_path {relay_url, direct_addrs}` |
| §4.3 step 2 remote id = announced | the gate; the stream's `endpoint_id` and `offers` |
| §4.3 step 3 only direct | `path`/`network` in `stream_opened`, `path_changed`, `stream_info` |
| §5.1 device identity, local endpoints | `start {secret_key}`; local endpoint per epoch with a fresh key, 5-minute grace |
| §5.2 proof of possession | `cert_proof {session_id}` |
| §5.2 checks | `cert::Verifier` (order: format, authority, signature, `v`, time with 300 s skew, role, `acct` in constant time, key format, revocation) |
| §5.3 names, TXT, split `n`, reads | `advertise_start`, `browse_start`, `discovery_feed`; trial-open with epochs − 1, 0, + 1; 32 records |
| §5.4 step 1 private addresses only | `dial_local` refuses public addresses; host drops public sources and non-private paths |
| §5.4 step 2 admission | per-source handshake slots, Retry, throttle per source |
| §5.4 step 3 `path.cert` with `bind` | `local::cert_message` / `check_cert_message` (certificate, then bind over the TLS exporter) |
| §5.4 step 5 framing | u32 big-endian length, ≤ 16 KiB in the exchange |
| §7 vectors | `tests/vectors/direct-vectors.json` (certificates, discovery and reads, local binds and `path.cert` checks, private addresses), checked by `cargo test`; the exporter over a real TLS connection is tested on loopback |

## Logging

The engine logs through `tracing` at debug level, with short endpoint ids
(10 hex characters) and stream numbers only: never stream content, keys,
certificates, offers, channel ids or IP addresses. Nothing is logged unless
the host installs a subscriber.

The sidecar installs one when `CCP_LOG` holds a tracing filter (`debug`,
`ccp_core=debug`). The network crates (`iroh*`, `noq*`, `netwatch`,
`portmapper`, `mdns_sd`, `hickory_*`), whose debug logs carry addresses,
stay at `warn` unless the filter names them (`debug,iroh=debug`).
