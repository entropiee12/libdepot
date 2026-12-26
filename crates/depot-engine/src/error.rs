// SPDX-License-Identifier: GPL-3.0-or-later

//! Typed error definitions for `depot-engine`.

use std::path::PathBuf;
use thiserror::Error;

/// Unified error type returned by `depot-engine` operations.
#[derive(Debug, Error)]
pub enum EngineError {
    /// Repository configuration is invalid.
    #[error("invalid repository config: {0}")]
    InvalidRepoConfig(String),

    /// Repository metadata failed TUF verification.
    #[error("metadata verification failed: {0}")]
    MetadataVerification(String),

    /// Metadata has expired relative to the verification clock.
    #[error("metadata expired: role={role}, expires={expires}")]
    MetadataExpired {
        /// TUF role name (`root`, `timestamp`, `snapshot`, `targets`).
        role: String,
        /// ISO-8601 expiration timestamp.
        expires: String,
    },

    /// Metadata rollback detected (version decreased below trusted version).
    #[error("metadata rollback detected for role={role}: trusted={trusted}, got={got}")]
    MetadataRollback {
        /// TUF role name.
        role: String,
        /// Previously trusted version.
        trusted: u64,
        /// Incoming version.
        got: u64,
    },

    /// Signature threshold was not satisfied or a signature was invalid.
    #[error("invalid signature: {0}")]
    InvalidSignature(String),

    /// Downloaded artifact failed SHA-256 verification.
    #[error("digest mismatch for {target}: expected {expected}, got {actual}")]
    DigestMismatch {
        /// Target identifier or path.
        target: String,
        /// Expected lowercase hex SHA-256 digest.
        expected: String,
        /// Actual lowercase hex SHA-256 digest.
        actual: String,
    },

    /// Download or artifact exceeded configured maximum size.
    #[error("artifact too large: {target} ({size} bytes > limit {limit} bytes)")]
    ArtifactTooLarge {
        /// Target identifier or path.
        target: String,
        /// Observed byte count.
        size: u64,
        /// Configured limit.
        limit: u64,
    },

    /// Fetching an artifact failed.
    #[error("fetch failed for {target}: {reason}")]
    FetchFailed {
        /// Target identifier or URL.
        target: String,
        /// Underlying failure message.
        reason: String,
    },

    /// Dependency resolution failed or found a conflict.
    #[error("dependency resolution failed: {0}")]
    ResolutionFailed(String),

    /// Shared-library ABI or architecture compatibility check failed.
    #[error("ABI incompatibility: {0}")]
    AbiMismatch(String),

    /// Package is already installed or missing when required.
    #[error("package state error: {0}")]
    PackageState(String),

    /// Package is held/pinned and cannot be upgraded or removed without explicit override.
    #[error("package '{package_id}' is held{}", reason.as_deref().map_or_else(String::new, |r| format!(": {r}")))]
    PackageHeld {
        /// Held package identifier.
        package_id: String,
        /// Optional hold reason.
        reason: Option<String>,
    },

    /// Downgrade refused because `downgrade_allowed` was `false`.
    #[error(
        "downgrade rejected for '{package_id}': installed {from_version} > target {to_version}"
    )]
    DowngradeRejected {
        /// Package identifier.
        package_id: String,
        /// Currently installed version.
        from_version: String,
        /// Incoming lower version.
        to_version: String,
    },

    /// SQLite database failed integrity verification.
    #[error("database integrity check failed: {0}")]
    DatabaseIntegrity(String),

    /// Exclusive file ownership conflict detected.
    #[error("file ownership conflict at {path}: owned by {owner}, requested by {requester}")]
    OwnershipConflict {
        /// Relative path inside the target root.
        path: String,
        /// Existing owner package ID (or `<untracked>`).
        owner: String,
        /// Incoming package ID attempting to claim the path.
        requester: String,
    },

    /// Target path escaped the configured isolated root directory.
    #[error("unsafe target path: {0}")]
    UnsafePath(String),

    /// Operation was cancelled via the engine cancellation token.
    #[error("operation cancelled")]
    Cancelled,

    /// Transaction state error or recovery failure.
    #[error("transaction error: {0}")]
    Transaction(String),

    /// SQLite database error.
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),

    /// JSON serialization or deserialization error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// `SemVer` parse error.
    #[error("invalid semver: {0}")]
    Semver(#[from] semver::Error),

    /// I/O error with optional path context.
    #[error("io error{}: {source}", path.as_ref().map_or_else(String::new, |p| format!(" at {}", p.display())))]
    Io {
        /// Path associated with the I/O operation, if known.
        path: Option<PathBuf>,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
}

impl EngineError {
    /// Wrap an [`std::io::Error`] with a path for diagnostics.
    #[must_use]
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: Some(path.into()),
            source,
        }
    }
}

/// Convenience result alias for `depot-engine`.
pub type Result<T> = std::result::Result<T, EngineError>;
