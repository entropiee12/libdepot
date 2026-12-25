// SPDX-License-Identifier: GPL-3.0-or-later

//! Core package-format types and safe archive/manifest handling for `libdepot`.
//!
//! All archive, manifest, digest, and validation logic lives in the shared
//! `depot-format` crate (Apache-2.0) and is re-exported here without duplication.

pub use depot_format::{
    archive, digest, error, manifest, DEFAULT_ZSTD_LEVEL, DPK_EXTENSION, MANIFEST_FILE_NAME,
    MAX_MANIFEST_BYTES, SCHEMA_VERSION,
};

pub use depot_format::error::{Error, Result};
pub use depot_format::manifest::{
    Architecture, Compatibility, ConfigFile, Dependency, Hooks, Manifest, Package, PackageRelation,
};
