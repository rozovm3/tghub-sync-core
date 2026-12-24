# tghub-sync-core

Client core of **TGHub Sync**, the end-to-end encrypted sync of the local data TGHub clients keep (saved copies of
deleted and edited messages, their media, settings) between the devices of one Telegram account. TGHub is an
unofficial Telegram client for iOS, Android and Windows built on the official sources.

This repository holds only the part linked into the public clients:

- `core/` — the Rust library. No primitive is implemented here: it wraps audited crates (RustCrypto, dalek).
- `ffi/` — its C ABI (`tgsync_*`, header `ffi/include/tghub_sync.h`), built as an `rlib` for a client's own Rust
  bundle or as a `staticlib`.

The sync server is a separate program; the clients talk to it only over the network. This repository contains no
server addresses, keys or tokens.

## Status

The engine is written and exposed through the C ABI; [docs/engine.md](docs/engine.md) says how a client drives it. It
covers the signed chain of devices, the encrypted logs and their merging, snapshots, pairing by a 9-digit code
(SPAKE2), media files, and the checks on the server. It has been tested against an in-memory server and
the real one. The clients are being connected to it; it has not been used on real devices yet. The recovery key and the
scope `Sensitive` on paired devices are missing. Its other limits are at the end of the same guide.

The protocol and the engine have been reviewed within the project only, not by anybody independent, and the protocol may
still change. The `spake2` crate has had no independent review either, by its own account.

## Building and checking

```
cargo test
cargo clippy --all-targets -- -D warnings
cargo deny check
cargo build --release -p tghub-sync-ffi --target <target>
```

The toolchain is pinned in `rust-toolchain.toml` to the one of the Android client's Rust bundle.

## License

MIT. Dependencies are limited to licences compatible with GPL-2.0 (see `deny.toml`), because the clients that link
the core are GPL.
