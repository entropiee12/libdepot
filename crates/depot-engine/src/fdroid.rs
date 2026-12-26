// SPDX-License-Identifier: GPL-3.0-or-later

//! Read-only F-Droid `index-v2.json` compatibility adapter.
//!
//! Normalizes F-Droid v2 package entries into [`RepoIndex`] / [`RepoIndexEntry`]
//! records while preserving repository-specific trust rules:
//! - NO default third-party repositories are enabled.
//! - Plaintext `http://` repository URLs are strictly rejected (`https://` and `file://` only).
//! - Malformed SHA-256 digests are rejected.

use std::collections::BTreeMap;

use semver::Version;
use serde::Deserialize;
use url::Url;

use crate::error::{EngineError, Result};
use crate::repo::{RepoIndex, RepoIndexEntry};
use crate::trust::validate_repo_url;

#[derive(Debug, Deserialize)]
struct FdroidIndexV2 {
    #[serde(default)]
    repo: Option<FdroidRepoMeta>,
    #[serde(default)]
    packages: BTreeMap<String, FdroidPackageV2>,
}

#[derive(Debug, Deserialize)]
struct FdroidRepoMeta {
    #[serde(default)]
    address: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FdroidPackageV2 {
    #[serde(default)]
    metadata: FdroidMetadataV2,
    #[serde(default)]
    versions: BTreeMap<String, FdroidVersionV2>,
}

#[derive(Debug, Default, Deserialize)]
struct FdroidMetadataV2 {
    #[serde(default)]
    name: Option<LocalizedText>,
    #[serde(default)]
    categories: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum LocalizedText {
    Plain(String),
    Map(BTreeMap<String, String>),
}

impl LocalizedText {
    fn pick(&self) -> Option<String> {
        match self {
            Self::Plain(s) => {
                let t = s.trim();
                (!t.is_empty()).then(|| t.to_string())
            }
            Self::Map(map) => map
                .get("en-US")
                .or_else(|| map.get("en"))
                .or_else(|| map.values().next())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        }
    }
}

#[derive(Debug, Deserialize)]
struct FdroidVersionV2 {
    manifest: FdroidManifestV2,
    file: FdroidFileV2,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FdroidManifestV2 {
    version_name: String,
    #[serde(default)]
    version_code: u64,
}

#[derive(Debug, Deserialize)]
struct FdroidFileV2 {
    name: String,
    sha256: String,
    #[serde(default)]
    size: u64,
}

fn validate_sha256_hex(raw: &str, package_id: &str) -> Result<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let ok = trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit());
    if !ok {
        return Err(EngineError::InvalidRepoConfig(format!(
            "F-Droid package '{package_id}' has invalid sha256 digest '{raw}'"
        )));
    }
    Ok(trimmed)
}

/// Normalize a loosely formatted Android `versionName` into a `SemVer` [`Version`].
fn parse_fdroid_version(raw: &str, version_code: u64) -> Version {
    let trimmed = raw.trim().trim_start_matches('v');
    if let Ok(v) = Version::parse(trimmed) {
        return v;
    }
    let mut parts = trimmed.split('.').take(3);
    let major = parts.next().and_then(|s| s.parse::<u64>().ok());
    let minor = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let patch = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    if let Some(maj) = major {
        return Version::new(maj, minor, patch);
    }
    Version::new(0, 0, version_code)
}

/// Parse an F-Droid `index-v2.json` document into a normalized [`RepoIndex`].
///
/// Validates:
/// - `repo_url` (and `repo.address` if present in the JSON) use `https://` or `file://` ONLY.
/// - Every selected file entry carries a valid 64-hex-character `sha256` digest.
///
/// # Errors
/// Returns [`EngineError::InvalidRepoConfig`] on unsafe URLs, malformed digests,
/// or invalid JSON structure.
pub fn parse_fdroid_index_v2(repo_id: &str, repo_url: &Url, input: &str) -> Result<RepoIndex> {
    if repo_id.trim().is_empty() {
        return Err(EngineError::InvalidRepoConfig(
            "F-Droid repo_id must not be empty".into(),
        ));
    }
    validate_repo_url(repo_id, repo_url)?;

    let parsed: FdroidIndexV2 = serde_json::from_str(input)?;
    if let Some(meta) = &parsed.repo {
        if let Some(addr) = &meta.address {
            let parsed_addr = Url::parse(addr).map_err(|e| {
                EngineError::InvalidRepoConfig(format!(
                    "F-Droid repo '{repo_id}' has invalid address '{addr}': {e}"
                ))
            })?;
            validate_repo_url(repo_id, &parsed_addr)?;
        }
    }

    let mut packages = Vec::new();
    for (pkg_id, pkg) in parsed.packages {
        let Some((_, latest)) = pkg
            .versions
            .into_iter()
            .max_by_key(|(_, v)| v.manifest.version_code)
        else {
            continue;
        };
        let sha256 = validate_sha256_hex(&latest.file.sha256, &pkg_id)?;
        let _ = latest.file.size;
        let version =
            parse_fdroid_version(&latest.manifest.version_name, latest.manifest.version_code);
        let name = pkg
            .metadata
            .name
            .as_ref()
            .and_then(LocalizedText::pick)
            .unwrap_or_else(|| pkg_id.clone());
        let primary_category = pkg
            .metadata
            .categories
            .first()
            .cloned()
            .unwrap_or_else(|| "apps".into());
        let tags = pkg.metadata.categories.into_iter().skip(1).collect();
        let raw_path = latest
            .file
            .name
            .strip_prefix('/')
            .unwrap_or(&latest.file.name);
        let target_path =
            depot_core::archive::validate_and_normalize_path(raw_path).map_err(|e| {
                EngineError::InvalidRepoConfig(format!(
                    "F-Droid package '{pkg_id}' has unsafe target path '{}': {e}",
                    latest.file.name
                ))
            })?;

        packages.push(RepoIndexEntry {
            id: pkg_id,
            name,
            version,
            primary_category,
            tags,
            target_path,
            sha256: Some(sha256),
            architectures: Vec::new(),
            abi_requires: Vec::new(),
        });
    }

    Ok(RepoIndex {
        schema: 1,
        repo_id: repo_id.to_string(),
        packages,
    })
}
