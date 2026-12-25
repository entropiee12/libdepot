# libdepot

Core Rust engine for Depot package management.

## Repositories

- [depot](https://github.com/entropiee12/depot) — Android application
- [libdepot](https://github.com/entropiee12/libdepot) — package-management engine
- [depot-cli](https://github.com/entropiee12/depot-cli) — command-line interface
- [depot-sdk](https://github.com/entropiee12/depot-sdk) — developer tooling
- [depot-format](https://github.com/entropiee12/depot-format) — shared package-format library
- [depot-spec](https://github.com/entropiee12/depot-spec) — public specifications

## Crates

- `depot-core` — shared format re-exports/wrappers built on `depot-format`
- `depot-engine` — repository config and priorities, TUF metadata and download verification, PubGrub dependency resolution, SQLite state database, isolated filesystem transactions, rollback/recovery, and ABI compatibility checks

## Build and Test

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Requires Rust 1.85+ (stable recommended).

## License

Source code is licensed under the [GNU General Public License v3.0 or later](LICENSE) (`GPL-3.0-or-later`).
Documentation is licensed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/).
