# Contributing to crawl-policy

Thank you for helping improve `crawl-policy`!

## Development Setup

Requirements: Rust 1.74+ (zero external crate dependencies).

```bash
git clone https://github.com/mghdotco/crawl-policy.git
cd crawl-policy
cargo test
```

## Guidelines

1. Keep the project dependency-free (`[dependencies]` stays empty in `Cargo.toml`).
2. Add unit/integration tests in `tests/integration.rs` for any new RFC 9309 rule, crawler token, XML feature, or formatter change.
3. Verify formatting, clippy, tests, and release build before opening a PR:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

## Proposing New Bots or Rules

Open an issue with the bot's official documentation link, user-agent token, operator, and category (`search`, `ai-search`, `ai-assistant`, or `ai-training`).
