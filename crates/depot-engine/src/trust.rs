// SPDX-License-Identifier: GPL-3.0-or-later

//! TUF repository verification and artifact downloads backed by [`tough`].
//!
//! Uses `tough` (`reqwest` 0.13 + `rustls` + `aws-lc-rs`, no OpenSSL) for:
//! - Pinned trusted root metadata and sequential root key rotation (`N+1.root.json`).
//! - `timestamp`, `snapshot`, and `targets` signature/threshold verification.
//! - Expiration enforcement (`ExpirationEnforcement::Safe`).
//! - Rollback and freeze protection persisted per repository in a dedicated datastore.
//! - Exact artifact length and SHA-256 digest verification on download.
//! - `https://` and local `file://` transport ONLY (refuses plaintext `http://` or
//!   downgrades to unsigned repositories).

use std::path::Path;

use futures::StreamExt;
use tough::{
    ExpirationEnforcement, FilesystemTransport, HttpTransportBuilder, Repository, RepositoryLoader,
    TargetName,
};
use url::Url;

use crate::error::{EngineError, Result};

/// Compute the lowercase hex SHA-256 digest of `bytes` (delegating to `depot-core`/`depot-format`).
#[must_use]
pub fn compute_sha256(bytes: &[u8]) -> String {
    depot_core::digest::sha256_bytes(bytes)
}

/// Verify that `bytes` match `expected_sha256` (case-insensitive hex).
///
/// # Errors
/// Returns [`EngineError::DigestMismatch`] when the computed digest differs.
pub fn verify_sha256(target: &str, bytes: &[u8], expected_sha256: &str) -> Result<()> {
    let actual = compute_sha256(bytes);
    let expected = expected_sha256.to_ascii_lowercase();
    if actual != expected {
        return Err(EngineError::DigestMismatch {
            target: target.to_string(),
            expected,
            actual,
        });
    }
    Ok(())
}

/// Summary of a verified target listed in a repository's TUF `targets.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetSummary {
    /// Target path inside the repository (e.g. `"packages/org.example.app-1.0.0.dpk"`).
    pub name: String,
    /// Expected artifact length in bytes.
    pub length: u64,
    /// Lowercase hex SHA-256 digest recorded in verified TUF metadata, if present.
    pub sha256: Option<String>,
}

/// Strictly validate that a repository URL uses `https://` or `file://`.
///
/// Refuses plaintext `http://` and all other schemes to prevent downgrade attacks.
///
/// # Errors
/// Returns [`EngineError::InvalidRepoConfig`] if the scheme is not `https` or `file`.
pub fn validate_repo_url(repo_id: &str, url: &Url) -> Result<()> {
    match url.scheme() {
        "https" | "file" => Ok(()),
        other => Err(EngineError::InvalidRepoConfig(format!(
            "repository '{repo_id}' refused unsafe URL scheme '{other}' (only https:// and file:// are allowed)"
        ))),
    }
}

/// Map a [`tough::error::Error`] into a typed [`EngineError`].
fn map_tough_error(err: &tough::error::Error) -> EngineError {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("hash") || lower.contains("digest") {
        EngineError::DigestMismatch {
            target: "tuf-target".into(),
            expected: "verified-hash".into(),
            actual: msg,
        }
    } else if lower.contains("expired") {
        EngineError::MetadataExpired {
            role: "tuf".into(),
            expires: msg,
        }
    } else if lower.contains("signature") || lower.contains("threshold") {
        EngineError::InvalidSignature(msg)
    } else if lower.contains("rollback")
        || lower.contains("older")
        || (lower.contains("version") && lower.contains("less than"))
    {
        EngineError::MetadataRollback {
            role: "tuf".into(),
            trusted: 0,
            got: 0,
        }
    } else {
        EngineError::MetadataVerification(msg)
    }
}

/// A TUF repository verified by [`tough`] with safe expiration, rollback, and hash enforcement.
#[derive(Debug)]
pub struct VerifiedRepository {
    repo: Repository,
    metadata_base_url: Url,
    targets_base_url: Url,
}

impl VerifiedRepository {
    /// Load and verify a TUF repository asynchronously.
    ///
    /// Both `metadata_base_url` and `targets_base_url` must use `https://` or `file://`.
    /// `datastore` MUST be repository-specific (e.g. `<root>/.depot/trust/<repo_id>/`)
    /// so rollback/version state is never mixed across repositories.
    ///
    /// # Errors
    /// Returns an error if URL schemes are disallowed, the pinned root is invalid,
    /// signatures fail verification, metadata is expired, or a rollback/freeze is detected.
    pub async fn load_async(
        repo_id: &str,
        metadata_base_url: Url,
        targets_base_url: Url,
        trusted_root_bytes: &[u8],
        datastore: &Path,
    ) -> Result<Self> {
        validate_repo_url(repo_id, &metadata_base_url)?;
        validate_repo_url(repo_id, &targets_base_url)?;
        if metadata_base_url.scheme() != targets_base_url.scheme() {
            return Err(EngineError::InvalidRepoConfig(format!(
                "repository '{repo_id}' metadata ({}) and targets ({}) URL schemes must match",
                metadata_base_url.scheme(),
                targets_base_url.scheme()
            )));
        }

        std::fs::create_dir_all(datastore).map_err(|e| EngineError::io(datastore, e))?;

        let repo = match metadata_base_url.scheme() {
            "file" => RepositoryLoader::new(
                &trusted_root_bytes,
                metadata_base_url.clone(),
                targets_base_url.clone(),
            )
            .transport(FilesystemTransport)
            .datastore(datastore)
            .expiration_enforcement(ExpirationEnforcement::Safe)
            .load()
            .await
            .map_err(|e| map_tough_error(&e))?,
            "https" => {
                let http_transport = HttpTransportBuilder::new().build();
                RepositoryLoader::new(
                    &trusted_root_bytes,
                    metadata_base_url.clone(),
                    targets_base_url.clone(),
                )
                .transport(http_transport)
                .datastore(datastore)
                .expiration_enforcement(ExpirationEnforcement::Safe)
                .load()
                .await
                .map_err(|e| map_tough_error(&e))?
            }
            other => {
                return Err(EngineError::InvalidRepoConfig(format!(
                    "unsupported transport scheme '{other}'"
                )));
            }
        };

        Ok(Self {
            repo,
            metadata_base_url,
            targets_base_url,
        })
    }

    /// Synchronous convenience wrapper around [`Self::load_async`].
    ///
    /// # Errors
    /// Returns the same errors as [`Self::load_async`], or if a Tokio runtime cannot be built.
    pub fn load_blocking(
        repo_id: &str,
        metadata_base_url: Url,
        targets_base_url: Url,
        trusted_root_bytes: &[u8],
        datastore: &Path,
    ) -> Result<Self> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| EngineError::MetadataVerification(format!("tokio runtime init: {e}")))?;
        rt.block_on(Self::load_async(
            repo_id,
            metadata_base_url,
            targets_base_url,
            trusted_root_bytes,
            datastore,
        ))
    }

    /// Verified metadata base URL.
    #[must_use]
    pub const fn metadata_base_url(&self) -> &Url {
        &self.metadata_base_url
    }

    /// Verified targets base URL.
    #[must_use]
    pub const fn targets_base_url(&self) -> &Url {
        &self.targets_base_url
    }

    /// Verified `root.json` version number.
    #[must_use]
    pub fn root_version(&self) -> u64 {
        self.repo.root().signed.version.get()
    }

    /// Verified `timestamp.json` version number.
    #[must_use]
    pub fn timestamp_version(&self) -> u64 {
        self.repo.timestamp().signed.version.get()
    }

    /// Verified `snapshot.json` version number.
    #[must_use]
    pub fn snapshot_version(&self) -> u64 {
        self.repo.snapshot().signed.version.get()
    }

    /// Verified `targets.json` version number.
    #[must_use]
    pub fn targets_version(&self) -> u64 {
        self.repo.targets().signed.version.get()
    }

    /// List all targets authenticated by the verified TUF metadata.
    #[must_use]
    pub fn targets(&self) -> Vec<TargetSummary> {
        self.repo
            .all_targets()
            .map(|(name, target)| TargetSummary {
                name: name.raw().to_string(),
                length: target.length,
                sha256: Some(hex::encode(&target.hashes.sha256)),
            })
            .collect()
    }

    /// Download and verify a target's bytes asynchronously with a hard `max_bytes` cap.
    ///
    /// `tough` automatically verifies the artifact's length and cryptographic hashes
    /// against the verified `targets.json`.
    ///
    /// # Errors
    /// Returns an error if the target is missing, exceeds `max_bytes`, fails to fetch,
    /// or fails length/hash verification.
    pub async fn read_target_bytes_async(
        &self,
        target_path: &str,
        max_bytes: u64,
    ) -> Result<Vec<u8>> {
        let target_name = TargetName::new(target_path)
            .map_err(|e| EngineError::MetadataVerification(format!("invalid target name: {e}")))?;

        let summary = self
            .repo
            .all_targets()
            .find(|(n, _)| n.raw() == target_path)
            .map(|(_, t)| t.length)
            .ok_or_else(|| {
                EngineError::MetadataVerification(format!(
                    "target '{target_path}' not listed in verified targets metadata"
                ))
            })?;

        if summary > max_bytes {
            return Err(EngineError::ArtifactTooLarge {
                target: target_path.to_string(),
                size: summary,
                limit: max_bytes,
            });
        }

        let Some(mut stream) = self
            .repo
            .read_target(&target_name)
            .await
            .map_err(|e| map_tough_error(&e))?
        else {
            return Err(EngineError::FetchFailed {
                target: target_path.to_string(),
                reason: "target missing from repository".into(),
            });
        };

        let mut buf = Vec::with_capacity(usize::try_from(summary).unwrap_or(0));
        while let Some(chunk) = stream.next().await {
            let bytes = chunk.map_err(|e| map_tough_error(&e))?;
            let new_len = u64::try_from(buf.len())
                .unwrap_or(u64::MAX)
                .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
            if new_len > max_bytes {
                return Err(EngineError::ArtifactTooLarge {
                    target: target_path.to_string(),
                    size: new_len,
                    limit: max_bytes,
                });
            }
            buf.extend_from_slice(&bytes);
        }

        Ok(buf)
    }

    /// Synchronous convenience wrapper around [`Self::read_target_bytes_async`].
    ///
    /// # Errors
    /// Returns the same errors as [`Self::read_target_bytes_async`].
    pub fn read_target_bytes_blocking(&self, target_path: &str, max_bytes: u64) -> Result<Vec<u8>> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| EngineError::MetadataVerification(format!("tokio runtime init: {e}")))?;
        rt.block_on(self.read_target_bytes_async(target_path, max_bytes))
    }
}
