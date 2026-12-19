# cavchat-p2p engine API

The engine gives CavCode (host) and the CavChat apps (client) authenticated
byte streams between devices of one CavChat account. It implements the iroh
parts of the direct-connections contract, `docs/DIRECT.md` in
`orelvis15/cavchat-cloud`: §4 (iroh path), §5.2 (certificate checks), §5.3
(discovery) and §5.4 (local session), under the security model of §1.

The session protocol on top of a stream (preamble `CVP1`, frames, keys,
`path.auth`, switching, `path.info`, keepalive) is the caller's: the engine
hands over a stream only once the peer is who it must be, and never looks
inside it.

Contents: [Surfaces](#surfaces) · [Commands](#commands) · [Events](#events) ·
[Errors](#errors) · [Streams and back-pressure](#streams-and-back-pressure) ·
[Limits](#limits) · [Sidecar](#sidecar) · [C ABI](#c-abi) · [JNI](#jni) ·
[iOS linking](#ios-linking) · [Mapping to DIRECT.md](#mapping-to-directmd) ·
[Logging](#logging)

## Surfaces

One engine, three ways in. All take the same JSON commands and give the same
JSON events.

| Surface | Who | Built as |
| --- | --- | --- |
| Sidecar `cavchat-p2p` | CavCode, CavChat desktop | `crates/ccp-sidecar`, JSON lines on stdio |
| C ABI `ccp.h` | CavChat iOS (Kotlin/Native cinterop) | `crates/ccp-ffi`, static library, pre-linked |
| JNI `CcpNative` | CavChat Android | `crates/ccp-ffi --features jni`, `libccp_ffi.so` |

An engine is one iroh endpoint with one Ed25519 key, in one role:

- **host** (CavCode): accepts `cavcode/path/1` from allowlisted endpoints and,
  with a certificate, `cavcode/local/1`; advertises on the local network.
- **client** (CavChat): accepts nothing; dials hosts; browses the local
  network.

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
- `relays`: up to 8 `https://` iroh relay URLs (the channel's `iroh_relays`,
  §2.1). Absent or empty: iroh's default relays.
- `no_relays`: `true` for no relays at all (direct addresses only).
- `port` (host): the UDP port for both IPv4 and IPv6; 0 or absent picks a free
  one. If the port is taken another one is picked.

Reply `{endpoint_id, role, port, secret_key?}`. `ALREADY_STARTED` if
started, `BIND_FAILED` if no socket could be opened.

**`shutdown`** — `{}`. Closes every stream (`stream_closed` with
`reason: "shutdown"`, peers see code 5), stops discovery and closes the
endpoint. `start` may follow. Freeing an engine (`ccp_engine_free`,
`destroy`, stdin closing) does this too.

**`status`** — `{}`. Reply `{started, endpoint_id, relay_url, direct_addrs,
role, port, streams, allowlist, local, advertising, browsing}`; before
`start` just `{started: false}`. `local` is `{configured: false}` or
`{configured: true, acct, dev, sid, exp, discovery, revoked}` (`revoked` is
the length of the list). `advertising` is the instance name or null.

**`addr`** — `{wait_ms?}` (≤ 30000). The endpoint's address for an offer
(§4.2): `{endpoint_id, relay_url, direct_addrs}`. With `wait_ms` it first
waits, up to that long, for a relay connection and the local addresses.
`direct_addrs` are `ip:port` strings, sorted.

**`network_changed`** — `{}`. Tells iroh the network changed (mobile apps on
connectivity changes) so it re-probes paths at once.

**`cert_proof`** — `{session_id}`. The proof of possession for
`POST /v1/remote/certificate` (§5.2), signed with the engine's key:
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
`{all: true}`. Removes entries: when the offer was used (one verified
connection, §1.4), when the channel closed, when the host stops. Reply
`{removed, entries}`. Entries also leave on expiry.

The gate checks the allowlist in iroh's handshake hooks: a connection from an
endpoint without an unexpired entry is closed right after the TLS handshake
(code 1) and never reaches the caller; the host gets a `rejected` event.
After the handshake the entry is checked again when the client opens its
stream. The stream's `offers` lists the offers the endpoint was admitted
for; the caller checks the preamble's offer against it (§4.3 step 2).

**`dial_path`** (client) — `{endpoint_id, relay_url?, direct_addrs?, timeout_ms?, tag?}`.
Connects to the offer's endpoint with its hints (at least one), opens the
stream and returns its description (see `stream_opened`) when the
connection is up. `timeout_ms` defaults to 10000, at most 30000. `tag` is an
opaque string echoed in the stream's events, for routing. Only the endpoint
dialed can complete the handshake (iroh TLS proves the endpoint key).
Errors: `UNREACHABLE`, `TIMEOUT`, `LIMIT`, `WRONG_ROLE`. A host that does not
admit the endpoint closes the connection with code 1: the dial fails, or the
stream closes at once with `code: 1`.

QUIC opens the stream on the host only when the client first writes: write
the preamble right after the dial.

### Local sessions (§5)

**`local_config`** — `{certificate, authorities, revoked?, discovery_key?}`.

- `certificate`: this device's certificate (§5.2). It is checked as a peer
  would check it: pinned authority, signature, version, validity, role equal
  to the engine's, `key` equal to the engine's endpoint id.
- `authorities`: the pinned authorities, `[{kid, public_key}]` (65-byte
  uncompressed P-256 points), at most 8. Production builds pass their pinned
  list, never the API's answer (§5.2 "Trust anchors").
- `revoked`: session ids (`GET /v1/remote/revocations`), at most 4096.
- `discovery_key`: 32 bytes, for discovery (§5.3).

Reply `{acct, dev, sid, role, exp, closed}`. A host starts accepting
`cavcode/local/1`. Calling it again replaces everything (renewal). Errors:
`CERT_INVALID` with `reason` (one of the certificate reasons below),
`INVALID_ARGS`.

**`set_revoked`** — `{revoked}`. Replaces the revocation list and closes
local sessions whose peer's `sid` is listed (`reason: "revoked"`, peers see
code 3). Reply `{closed}`. Hosts call it every 10 minutes while online;
clients before a local session (§5.2).

**`local_clear`** — `{}`. Sign-out: forgets certificate, authorities, list and
discovery key, stops advertising and browsing, closes local sessions
(`reason: "cleared"`, peers see code 3); a host refuses `cavcode/local/1`
again. Reply `{closed}`.

**`dial_local`** (client) — `{endpoint_id, addrs, timeout_ms?, tag?}`.
Connects without relays to the record's `addrs` (`ip:port`, 1–16), runs the
certificate exchange of §5.4 step 3 and returns the stream's description
with `peer` (the host's verified certificate fields). `timeout_ms` defaults
to 5000. Errors: `NOT_CONFIGURED` (no `local_config`), `CERT_INVALID` with
`reason` (the host's certificate failed), `UNREACHABLE` (also when the host
refused ours: it closes the connection), `TIMEOUT`.

The exchange (both sides, inside the engine): the client opens the stream
and writes `{"t":"path.cert","v":1,"cert":"…"}`, the host checks it (role
`client`, `key` = the connection's endpoint id, same `acct`, not revoked)
and answers with its own, which the client checks the same way (role
`host`). Each message is `length (u32 big-endian) || UTF-8 JSON` (at most
16 KiB here), as on the rest of the local path (§5.4 step 5). 5 s for the
whole exchange. After it the stream is the caller's: `path.info` both ways
comes next, with the same framing.

Certificate reasons: `malformed`, `unknown_authority`, `bad_signature`,
`version`, `not_valid_now`, `wrong_role`, `wrong_account`, `bad_key`,
`wrong_key`, `revoked`. The exchange adds `io`, `protocol` and `timeout`.

A host closes a local session when its peer's certificate expires (checked
every second), and on `set_revoked` and `local_clear`.

### Discovery (§5.3)

**`advertise_start`** (host) — `{name?, dev}`. Advertises `_cavcode._udp` on
the engine's port with this hour's instance name and the sealed record
`{name, dev, endpoint_id}` (name cut to 60 characters), and advertises again
when the epoch changes, with a new nonce. Needs `discovery_key`. Reply
`{instance, port}`. One `error` event if the network refuses it.

**`advertise_stop`** — `{}`.

**`browse_start`** (client) — `{}`. Browses `_cavcode._udp`; records of this
account (names of epoch − 1, epoch, epoch + 1 that decrypt) become
`peer_found`, their removal `peer_lost`. Needs `discovery_key`. Android:
hold a `WifiManager.MulticastLock` while browsing.

**`browse_stop`** — `{}`. Stops and forgets what was found.

**`discovery_feed`** — `{instance, txt, addrs, port}`. For iOS, which browses
with `NWBrowser` (raw multicast needs an entitlement): hand each resolved
record in. `txt` is an object (`{"v":"1","n":"…","n1":"…"}`) or a list of
`"k=v"` strings; `addrs` are IPs (or `ip:port`, then `port` may be 0). Reply
`{found}`: the peer, or null if the record is not this account's, is from
another hour or is broken (§5.3 "TXT strings"). New peers also come as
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
  `peer_found`, `peer_lost`, `error`, `events_dropped`.
- **stream** (ordered, never dropped, bounded by back-pressure):
  `stream_opened`, `stream_data`, `path_changed`, `stream_end`,
  `stream_closed`. Every stream's first event is `stream_opened` and its last
  `stream_closed`.

Control events come out first when both lanes have some.

| Event | Fields | When |
| --- | --- | --- |
| `addr_changed` | `endpoint_id, relay_url, direct_addrs` | the endpoint's address changed (new offer material) |
| `rejected` | `endpoint_id, alpn, reason` | the host refused a connection: `not_allowed`, `local_disabled`, `busy` (16 pending), or a certificate/exchange reason. Throttled endpoints are refused silently |
| `peer_found` | `endpoint_id, name, dev, addrs` | a host of this account on this network, new or changed |
| `peer_lost` | `endpoint_id` | it left (or its epoch is too old) |
| `error` | `code, message` | a background task failed (advertising) |
| `events_dropped` | `count` | control events lost to a full queue |
| `stream_opened` | the description: `stream_id, alpn ("path"/"local"), endpoint_id, dialed, path, network, rtt_ms, tag?, offers? (host, path), peer? (local: acct, dev, sid, role, exp)` | a stream is ready |
| `stream_data` | `stream_id` + bytes | bytes arrived, in order (≤ 64 KiB per event) |
| `path_changed` | `stream_id, path, network, rtt_ms` | the selected route changed |
| `stream_end` | `stream_id` | the peer finished its direction |
| `stream_closed` | `stream_id, reason, code?` | the stream is gone: `closed` (by us), `peer_closed` (+`code`), `lost` (timeout, reset), `shutdown`, `revoked`, `expired`, `cleared` |

**Path reporting** (§4.3 step 3, §3.9): `path` is `direct` (the selected QUIC
path is an IP path), `relay` (through an iroh relay) or `none`; `network` is
`private` (loopback, RFC 1918, link-local, CGNAT `100.64.0.0/10`, ULA
`fc00::/7`, IPv6 link-local and the deprecated site-local `fec0::/10`, which
Android emulators use) or `public`, for direct paths only (null on a
relay); `rtt_ms` is iroh's estimate. The caller moves traffic to the iroh path
only while `path` is `direct` and goes back to the relay after 10 s on
`relay`.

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
| `DISCOVERY_UNAVAILABLE` | no multicast DNS here (iOS) |
| `SHUTDOWN` | the engine is shutting down |
| `INTERNAL` | a bug (a panic is caught and reported as this) |

Messages are for diagnostics and never contain content, keys, offers or IP
addresses.

## Streams and back-pressure

One bidirectional QUIC stream per connection, opened by the dialing side.

- **Sending**: each stream has a queue of 2 writes. `write` returns once QUIC
  accepted the bytes, and QUIC accepts only what the peer's flow-control
  window allows (2 MiB per stream, 4 MiB per connection). A peer that stops
  reading stops the writer.
- **Receiving**: `stream_data` events hold their bytes against a 4 MiB budget
  per engine until the caller takes (and drops) the event; when the budget is
  full the engine stops reading the streams, so QUIC stops the peer. A caller
  that stops polling events stops its peers, not its memory.

Nothing in the engine grows without bound: every queue, table and list has a
cap (below).

## Limits

| What | Limit |
| --- | --- |
| Streams | 64 per engine, 4 per remote endpoint |
| Write | 2 MiB per call, 2 queued per stream |
| Receive budget | 4 MiB of undelivered `stream_data` per engine |
| `stream_data` | ≤ 64 KiB per event |
| Allowlist | 256 entries, ≤ 300 s each (default 60 s) |
| Handshakes in progress (host) | 64; 10 s each |
| Local exchanges waiting for a certificate | 16, 5 s each (§5.4) |
| Local failures | 10 in 60 s refuse the endpoint for 60 s; 1024 endpoints tracked |
| Authorities / revoked sids | 8 / 4096 |
| Certificate | 4096 bytes |
| Discovery | 32 peers, 8 addresses each; names ≤ 60 characters |
| Relays / direct addresses per dial | 8 / 16 |
| Dial timeout | default 10 s (local 5 s), at most 30 s |
| Control events queued | 256 |
| Sidecar line | 4 MiB |

## Sidecar

`cavchat-p2p` reads one JSON object per line on stdin and writes one per line
on stdout. stderr carries logs only, and only with `CCP_LOG` set (a tracing
filter: `debug`, `ccp_core=debug,iroh=warn`). `cavchat-p2p --version` prints
the version.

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
  those that wait on the network or a stream — `dial_path`, `dial_local`,
  `addr`, `finish`, `network_changed` — which run beside the others, so their
  replies may come later. `write` is queued on its stream before the next
  line is read (writes keep stdin order) and replies once QUIC took the
  bytes. When a stream's queue is full the sidecar stops reading stdin until
  it drains: a caller that waits for each write's reply before sending the
  next write to that stream never blocks the other commands.
- Events are taken only as fast as stdout is read.
- A line that is not a JSON object, or longer than 4 MiB, gets a reply with
  `id: null` (`INVALID_ARGS`, `TOO_LARGE`); the sidecar goes on.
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
- `ccp_next_event` returns NULL on timeout. The bytes of `stream_data` come
  out in `blob`/`blob_len` (free them with `ccp_free_bytes`).
- `ccp_write` returns the bytes written or `CCP_WRITE_NO_STREAM` (-1),
  `CCP_WRITE_CLOSED` (-2), `CCP_WRITE_TOO_LARGE` (-3), `CCP_WRITE_INVALID`
  (-4), `CCP_WRITE_INTERNAL` (-5).
- `ccp_engine_free` shuts down (≤ 5 s); no other thread may use the engine
  then. No panic crosses the boundary.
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

Handles are registry ids, not pointers: `destroy` while another thread waits
in `nextEvent` is safe (that thread returns when its wait ends). `create`
returns 0 if the runtime could not start.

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
| §1.3 iroh's hooks refuse unannounced endpoints | gate in `before_connect`/`after_handshake`; `allow`, `disallow` |
| §1.4 offers short, single use | allowlist TTL 60 s (≤ 300 s); caller `disallow {offer}` once used |
| §1.6 certificates on both sides | `local_config`, exchange inside `dial_local` / host accept |
| §1.7 discovery reveals nothing | hourly HMAC instance names, AES-256-GCM record |
| §1.8 revocation | `set_revoked`, expiry sweep, `local_clear` |
| §4.1 identity, ALPNs, relays | `start {secret_key, relays}`; `cavcode/path/1`, `cavcode/local/1` |
| §4.2 offer `iroh` object | `addr` (`endpoint_id`, `relay_url`, `direct_addrs`) |
| §4.2 allowlist | `allow {endpoint_id, offer, channel}` |
| §4.3 step 1 dial with hints, one bidi stream | `dial_path {relay_url, direct_addrs}` |
| §4.3 step 2 remote id = announced | the gate; the stream's `endpoint_id` and `offers` |
| §4.3 step 3 only direct | `path`/`network` in `stream_opened`, `path_changed`, `stream_info` |
| §5.1 device identity | `start {secret_key}`; generated key returned once |
| §5.2 proof of possession | `cert_proof {session_id}` |
| §5.2 checks | `cert::Verifier` (order: format, authority, signature, `v`, time with 300 s skew, role, `acct` in constant time, key format, revocation) + key = endpoint |
| §5.3 names, TXT, split `n` | `advertise_start`, `browse_start`, `discovery_feed` |
| §5.4 steps 1–3, 5 | `dial_local`; gate (16 pending, 5 s, throttle); `path.cert` exchange with u32 framing |
| §7 vectors | `tests/vectors/direct-vectors.json`, checked by `cargo test` |

## Logging

The engine logs through `tracing` at debug level, with short endpoint ids
(10 hex characters) and stream numbers only: never stream content, keys,
certificates, offers, channel ids or IP addresses. Nothing is logged unless
the host installs a subscriber (the sidecar does with `CCP_LOG`).
