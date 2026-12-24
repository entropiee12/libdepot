# Architecture

Layers (bottom-up): `depot-core` (types, manifest, archive inspection) →
future `depot-repository`, `depot-resolver`, `depot-crypto`, `depot-fdroid`.

Rules:
- No crate may depend on a sibling via a filesystem path in committed manifests.
- `depot-core` has no network, no global state, no async.
- Untrusted input always passes through explicit limits before allocation or writes.
