# Architecture

Layers (bottom-up):
1. `depot-format` (external, Apache-2.0) — `.dpk` PAX TAR + Zstandard format, `depot.toml` manifest model, hostile-archive defenses, SHA-256 helpers.
2. `depot-core` (GPL-3.0-or-later) — re-exports and wraps `depot-format` types without duplicating archive or manifest logic.
3. `depot-engine` (GPL-3.0-or-later) — repository config and priorities, TUF-compatible metadata and download verification, PubGrub dependency resolution, SQLite package database, isolated filesystem transactions, rollback recovery, ABI compatibility checks, and C/JNI-ready façade types.

Rules:
- `libdepot` enforces `unsafe_code = "forbid"`; raw `extern "C"` / JNI shims live in `depot` (`rust/depot-jni`).
- `depot-core` has no network, no global state, and no async runtime.
- Untrusted input always passes through explicit size/count/path limits before allocation or writes.
- Every filesystem transaction operates inside an explicitly configured root directory.
