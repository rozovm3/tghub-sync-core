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

The C ABI (stage 0.5, integration check) has the version and a known-answer self-test of HKDF-SHA-256,
XChaCha20-Poly1305 and Ed25519. In the Rust library, not yet exposed to the clients: key derivation, the signed
chain of devices, the encrypted per-device logs, pairing by a 9-digit code (SPAKE2), the records and their merging. The protocol has had no
independent review yet and may change; neither has the `spake2` crate, by its own account.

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
