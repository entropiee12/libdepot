# AGENTS.md — libdepot

- Keep `depot-core` free of Android/JNI dependencies; Android integration belongs elsewhere.
- No `unsafe` without a documented `// SAFETY:` justification and maintainer review.
- Every public error path must be typed (`thiserror`), not stringly-typed.
- Archive/parsing code is security-critical: tests must cover malicious inputs.
- Do not weaken lints or add `#[allow]` without a written reason.
