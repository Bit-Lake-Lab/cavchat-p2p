# noq-udp 1.4.0 (vendored with one change)

A copy of `noq-udp` 1.4.0 from crates.io (MIT or Apache-2.0, see the licence
files), used through `[patch.crates-io]` in the root `Cargo.toml`. The same
copy ships in the Neo Mambí engine (`neo_mambi_p2p/vendor/noq-udp`).

Only change (`src/unix.rs`, `UdpSocketState::new`): on Android
`max_gso_segments` starts at 1, that is, without GSO (`UDP_SEGMENT`).

Why: on a Pixel 10a the Wi-Fi driver answers `EIO` to every `sendmsg` with
`UDP_SEGMENT` towards the LAN. noq-udp lowers `max_gso_segments` to 1 after the
first error, but iroh 1.4.1 caches the value when it creates the socket
(`socket/transports.rs`, `max_transmit_segments`), so noq keeps building GSO
batches, all of them fail and the direct path goes silent until it times out.

Drop this copy when iroh propagates the GSO fallback.
