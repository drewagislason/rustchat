# rustchat

A chat client (`rustchat`) and a server (`rustserver`) that passes messages between clients and verifies identity, written in Rust.

## Layout

This is a Cargo workspace with three crates:

- `crates/rustchat-core`: shared library used by both binaries. The protocol will live here (nothing yet).
- `crates/rustserver`: the server binary.
- `crates/rustchat`: the client binary.

## Commands

Run these from the top-level directory:

```sh
cargo build              # builds all three crates
cargo test               # runs all tests
cargo run -p rustserver  # runs the server
cargo run -p rustchat    # runs the client
cargo clean              # deletes target/ (like make clean)
```
