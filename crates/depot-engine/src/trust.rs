// SPDX-License-Identifier: GPL-3.0-or-later

//! TUF-compatible metadata verification and SHA-256 download verification.
//!
//! This module provides strict, deterministic verification of signed repository
//! metadata (`root`, `targets`) using Ed25519 signatures, threshold enforcement,
//! expiration checks, and rollback protection, plus streaming/bounded SHA-256
//! verification for downloaded `.dpk` artifacts.
//!
//! It is intentionally decoupled from a specific HTTP runtime behind the
//! [`ArtifactFetcher`] trait so higher layers can plug in `reqwest`/`rustls`
//! or `tough` transport adapters while core trust logic stays testable offline.

use std::collections::{BTreeMap, HashSet};

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{EngineError, Result};

/// Signed metadata envelope mirroring TUF's `Signed` structure.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedMetadata<T> {
    /// Signatures keyed by hex-encoded SHA-256 key ID of the Ed25519 public key.
    pub signatures: Vec<MetadataSignature>,
    /// Signed metadata payload.
    pub signed: T,
}

/// Single detached Ed25519 signature over the canonical JSON encoding of `signed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataSignature {
    /// Hex-encoded SHA-256 digest of the raw 32-byte Ed25519 public key.
    pub keyid: String,
    /// Hex-encoded 64-byte Ed25519 signature.
    pub sig: String,
}

/// Trusted Ed25519 public key entry inside [`RootMetadata`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedKey {
    /// Key type (must be `"ed25519"`).
    pub keytype: String,
    /// Hex-encoded 32-byte Ed25519 public key.
    pub keyval: String,
}

/// Role delegation policy (key IDs and signing threshold).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolePolicy {
    /// Authorized key IDs for this role.
    pub keyids: Vec<String>,
    /// Minimum distinct valid signatures required.
    pub threshold: usize,
}

/// TUF-compatible root metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootMetadata {
    /// Monotonic metadata version number (rollback-protected).
    pub version: u64,
    /// Expiration timestamp in UTC.
    pub expires: DateTime<Utc>,
    /// Authorized keys indexed by key ID.
    pub keys: BTreeMap<String, TrustedKey>,
    /// Per-role signing policies (`"root"`, `"targets"`).
    pub roles: BTreeMap<String, RolePolicy>,
}

/// Artifact metadata recorded in [`TargetsMetadata`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetInfo {
    /// Expected artifact length in bytes.
    pub length: u64,
    /// Expected hashes keyed by algorithm name (must include `"sha256"`).
    pub hashes: BTreeMap<String, String>,
}

/// TUF-compatible targets metadata mapping artifact paths to digests and sizes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetsMetadata {
    /// Monotonic metadata version number (rollback-protected).
    pub version: u64,
    /// Expiration timestamp in UTC.
    pub expires: DateTime<Utc>,
    /// Map of relative target path (e.g. `"packages/org.example.app-1.0.0.dpk"`) to metadata.
    pub targets: BTreeMap<String, TargetInfo>,
}

/// Compute the lowercase hex SHA-256 digest of `bytes`.
#[must_use]
pub fn compute_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Compute the canonical key ID for a raw 32-byte Ed25519 public key.
#[must_use]
pub fn ed25519_key_id(public_key_bytes: &[u8; 32]) -> String {
    compute_sha256(public_key_bytes)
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

/// Canonical JSON serialization helper used for signing and verifying metadata.
///
/// # Errors
/// Returns [`EngineError::Json`] if serialization fails.
pub fn canonical_json<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    // serde_json serializes structs in field order and BTreeMap in sorted key order.
    Ok(serde_json::to_vec(value)?)
}

fn verify_role_signatures<T: Serialize>(
    role: &str,
    envelope: &SignedMetadata<T>,
    keys: &BTreeMap<String, TrustedKey>,
    policy: &RolePolicy,
) -> Result<()> {
    if policy.threshold == 0 {
        return Err(EngineError::MetadataVerification(format!(
            "role '{role}' has invalid threshold 0"
        )));
    }
    let payload = canonical_json(&envelope.signed)?;
    let authorized: HashSet<&str> = policy.keyids.iter().map(String::as_str).collect();
    let mut valid_signers: HashSet<&str> = HashSet::new();

    for sig_entry in &envelope.signatures {
        if !authorized.contains(sig_entry.keyid.as_str()) {
            continue;
        }
        let Some(key_def) = keys.get(&sig_entry.keyid) else {
            continue;
        };
        if key_def.keytype != "ed25519" {
            return Err(EngineError::InvalidSignature(format!(
                "unsupported keytype '{}' for key {}",
                key_def.keytype, sig_entry.keyid
            )));
        }
        let key_bytes: [u8; 32] = hex::decode(&key_def.keyval)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| {
                EngineError::InvalidSignature(format!(
                    "invalid public key hex for {}",
                    sig_entry.keyid
                ))
            })?;
        if ed25519_key_id(&key_bytes) != sig_entry.keyid {
            return Err(EngineError::InvalidSignature(format!(
                "keyid mismatch for key {}",
                sig_entry.keyid
            )));
        }
        let verifying_key = VerifyingKey::from_bytes(&key_bytes).map_err(|e| {
            EngineError::InvalidSignature(format!("invalid ed25519 key {}: {e}", sig_entry.keyid))
        })?;
        let sig_bytes: [u8; 64] = hex::decode(&sig_entry.sig)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| {
                EngineError::InvalidSignature(format!(
                    "invalid signature hex for {}",
                    sig_entry.keyid
                ))
            })?;
        let signature = Signature::from_bytes(&sig_bytes);
        verifying_key.verify(&payload, &signature).map_err(|e| {
            EngineError::InvalidSignature(format!(
                "signature verification failed for role '{role}' key {}: {e}",
                sig_entry.keyid
            ))
        })?;
        valid_signers.insert(sig_entry.keyid.as_str());
    }

    if valid_signers.len() < policy.threshold {
        return Err(EngineError::InvalidSignature(format!(
            "role '{role}' requires {} valid signatures, got {}",
            policy.threshold,
            valid_signers.len()
        )));
    }
    Ok(())
}

/// Verify root metadata against a previously trusted root (or pinned bootstrap root).
///
/// Enforces:
/// - Signature threshold from the trusted root's `"root"` role.
/// - Self-signature threshold from the incoming root's `"root"` role.
/// - Monotonic version (rejects rollback below `trusted.version`).
/// - Expiration relative to `now`.
///
/// # Errors
/// Returns an error on invalid signatures, untrusted keys, rollback, or expiration.
pub fn verify_root(
    trusted: &RootMetadata,
    incoming: &SignedMetadata<RootMetadata>,
    now: DateTime<Utc>,
) -> Result<()> {
    let trusted_policy = trusted.roles.get("root").ok_or_else(|| {
        EngineError::MetadataVerification("trusted root missing 'root' role".into())
    })?;
    let incoming_policy = incoming.signed.roles.get("root").ok_or_else(|| {
        EngineError::MetadataVerification("incoming root missing 'root' role".into())
    })?;

    verify_role_signatures("root", incoming, &trusted.keys, trusted_policy)?;
    verify_role_signatures("root", incoming, &incoming.signed.keys, incoming_policy)?;

    if incoming.signed.version < trusted.version {
        return Err(EngineError::MetadataRollback {
            role: "root".into(),
            trusted: trusted.version,
            got: incoming.signed.version,
        });
    }
    if incoming.signed.expires <= now {
        return Err(EngineError::MetadataExpired {
            role: "root".into(),
            expires: incoming.signed.expires.to_rfc3339(),
        });
    }
    Ok(())
}

/// Verify targets metadata against a verified root and optional previously trusted version.
///
/// # Errors
/// Returns an error on invalid signatures, untrusted keys, rollback, or expiration.
pub fn verify_targets(
    root: &RootMetadata,
    min_version: Option<u64>,
    incoming: &SignedMetadata<TargetsMetadata>,
    now: DateTime<Utc>,
) -> Result<()> {
    let policy = root.roles.get("targets").ok_or_else(|| {
        EngineError::MetadataVerification("trusted root missing 'targets' role".into())
    })?;
    verify_role_signatures("targets", incoming, &root.keys, policy)?;

    if let Some(trusted_version) = min_version {
        if incoming.signed.version < trusted_version {
            return Err(EngineError::MetadataRollback {
                role: "targets".into(),
                trusted: trusted_version,
                got: incoming.signed.version,
            });
        }
    }
    if incoming.signed.expires <= now {
        return Err(EngineError::MetadataExpired {
            role: "targets".into(),
            expires: incoming.signed.expires.to_rfc3339(),
        });
    }
    Ok(())
}

/// Abstraction for fetching raw target bytes from a repository.
///
/// Implementations may wrap `reqwest`/`rustls` or local file repositories.
pub trait ArtifactFetcher {
    /// Fetch raw bytes for `target_path`, refusing payloads larger than `max_bytes`.
    ///
    /// # Errors
    /// Returns [`EngineError::FetchFailed`] or [`EngineError::ArtifactTooLarge`].
    fn fetch(&self, target_path: &str, max_bytes: u64) -> Result<Vec<u8>>;
}

/// Fetch an artifact and strictly verify its size and SHA-256 digest against [`TargetsMetadata`].
///
/// # Errors
/// Returns an error if the target is not present in metadata, lacks a `sha256` hash,
/// exceeds `max_bytes` or `target.length`, fails to fetch, or fails SHA-256 verification.
pub fn fetch_verified_target(
    targets: &TargetsMetadata,
    fetcher: &dyn ArtifactFetcher,
    target_path: &str,
    max_bytes: u64,
) -> Result<Vec<u8>> {
    let info = targets.targets.get(target_path).ok_or_else(|| {
        EngineError::MetadataVerification(format!(
            "target '{target_path}' not listed in verified targets metadata"
        ))
    })?;
    let expected_sha256 = info.hashes.get("sha256").ok_or_else(|| {
        EngineError::MetadataVerification(format!(
            "target '{target_path}' missing required sha256 hash"
        ))
    })?;
    if info.length > max_bytes {
        return Err(EngineError::ArtifactTooLarge {
            target: target_path.to_string(),
            size: info.length,
            limit: max_bytes,
        });
    }
    let bytes = fetcher.fetch(target_path, info.length.min(max_bytes))?;
    let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if actual_len != info.length {
        return Err(EngineError::MetadataVerification(format!(
            "length mismatch for '{target_path}': expected {}, got {actual_len}",
            info.length
        )));
    }
    verify_sha256(target_path, &bytes, expected_sha256)?;
    Ok(bytes)
}
