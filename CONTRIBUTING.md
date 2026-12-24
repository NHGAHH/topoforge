# Contributing to topoforge

Thank you for your interest in contributing to `topoforge`!

## Development Setup

```bash
rustup component add rustfmt clippy
rustup target add wasm32-unknown-unknown
cargo test
```

## Guidelines

1. Keep `topoforge-core` and `topoforge-parsers` strictly synchronous, deterministic, and I/O-free so they build cleanly for native, Python (PyO3), and WebAssembly (`wasm32-unknown-unknown`).
2. Use `BTreeMap` / `BTreeSet` inside inference loops so output is strictly order-independent.
3. Never commit private IP addresses, real hostnames, customer configs, or credentials. Use RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), synthetic RFC 1918 subnets, and locally administered MAC addresses (`02:00:00:xx:xx:xx`).
4. Run all quality checks before opening a pull request:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build -p topoforge-wasm --target wasm32-unknown-unknown --release
```
