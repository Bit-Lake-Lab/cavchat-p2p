# cavchat-p2p

Direct connections between the devices of one CavChat account, for CavCode
remote sessions: one Rust engine on [iroh](https://iroh.computer) (QUIC
between Ed25519 endpoint keys, hole punching, relay fallback) that CavCode
and the CavChat apps share.

It implements phases 2 and 3 of the direct-connections contract
(`docs/DIRECT.md` in `Bit-Lake-Lab/cavchat-cloud`):

- **iroh path** (`cavcode/path/1`): the host admits only the endpoint ids
  announced for its open offers, checked in iroh's handshake hooks; streams
  report whether they run direct or through a relay, on this network or
  across the internet.
- **local sessions** (`cavcode/local/1`): on separate local endpoints with
  a fresh key every hour, from private addresses only and with no relay at
  all, both sides prove with account certificates bound to the connection
  that they belong to the same account before the engine hands over the
  stream.
- **discovery**: encrypted DNS-SD records under random names that only
  devices of the account can read, naming the hour's local endpoint.

| Crate | What it is |
| --- | --- |
| `crates/ccp-core` | the engine: gate, allowlist, certificates, discovery, streams, events |
| `crates/ccp-ffi` | C ABI (`include/ccp.h`) and JNI (`--features jni`) for the mobile apps |
| `crates/ccp-sidecar` | `cavchat-p2p`, the engine as a process on JSON lines (CavCode, CavChat desktop) |

The exact API, events, errors, limits, sidecar framing and iOS linking:
[`docs/ENGINE_API.md`](docs/ENGINE_API.md).

```sh
cargo test --workspace
cargo clippy --workspace --all-targets --features ccp-ffi/jni
scripts/build-all.sh          # every artifact, see the script's header
```

`tests/vectors/direct-vectors.json` is a copy of the cross-language vectors
of cavchat-cloud (`docs/direct-vectors.json`, as of cavchat-cloud #25);
refresh it when they change. `cargo test` checks every section of it:
certificates, discovery records and reads, local binds and `path.cert`
checks, private addresses.

Apache-2.0. Copyright (c) 2026 Bit Lake Lab. See `LICENSE` and `NOTICE`.
