# AGENTS.md — libdepot

- Keep `depot-core` and `depot-engine` free of Android/JNI dependencies; raw JNI shims belong in `depot`.
- `unsafe_code = "forbid"` at the workspace level; do not weaken lints or add `#[allow]` without a written reason.
- Every public error path must be typed (`thiserror`), not stringly-typed.
- Archive, trust, signature, and transaction code is security-critical: tests must cover malicious and failure inputs.
