// SPDX-License-Identifier: GPL-3.0-or-later

//! Repository configuration, explicit priority ordering, and multi-repo selection.

use std::collections::BTreeMap;

use semver::Version;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::abi::{AbiRequirement, Arch};
use crate::error::{EngineError, Result};

/// Configuration for a single Depot package repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoConfig {
    /// Stable repository identifier (e.g. `"official"`, `"community"`).
    pub id: String,
    /// Base URL for repository metadata and artifacts.
    pub url: Url,
    /// Explicit priority: **higher value wins** when selecting packages across repositories.
    pub priority: i32,
    /// Whether this repository participates in resolution and metadata refreshes.
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Trusted hex-encoded Ed25519 root key IDs or public keys pinned for this repository.
    #[serde(default)]
    pub trusted_root_keys: Vec<String>,
}

const fn default_enabled() -> bool {
    true
}

impl RepoConfig {
    /// Validate repository configuration fields.
    ///
    /// # Errors
    /// Returns [`EngineError::InvalidRepoConfig`] if the ID is empty/invalid or URL scheme is unsafe.
    pub fn validate(&self) -> Result<()> {
        let id_ok = !self.id.is_empty()
            && self
                .id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.');
        if !id_ok {
            return Err(EngineError::InvalidRepoConfig(format!(
                "invalid repository id '{}'",
                self.id
            )));
        }
        crate::trust::validate_repo_url(&self.id, &self.url)?;
        Ok(())
    }
}

/// Ordered set of configured repositories.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RepoSet {
    repos: Vec<RepoConfig>,
}

impl RepoSet {
    /// Create a validated [`RepoSet`], rejecting duplicate repository IDs.
    ///
    /// # Errors
    /// Returns [`EngineError::InvalidRepoConfig`] on invalid config or duplicate IDs.
    pub fn new(repos: Vec<RepoConfig>) -> Result<Self> {
        let mut seen = std::collections::HashSet::new();
        for repo in &repos {
            repo.validate()?;
            if !seen.insert(repo.id.as_str()) {
                return Err(EngineError::InvalidRepoConfig(format!(
                    "duplicate repository id '{}'",
                    repo.id
                )));
            }
        }
        Ok(Self { repos })
    }

    /// Return enabled repositories sorted by explicit priority descending,
    /// then by repository ID ascending for deterministic tie-breaking.
    #[must_use]
    pub fn enabled_by_priority(&self) -> Vec<&RepoConfig> {
        let mut list: Vec<&RepoConfig> = self.repos.iter().filter(|r| r.enabled).collect();
        list.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.id.cmp(&b.id)));
        list
    }

    /// Look up a repository by ID.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&RepoConfig> {
        self.repos.iter().find(|r| r.id == id)
    }

    /// Look up the configured priority for a repository ID.
    #[must_use]
    pub fn priority_of(&self, id: &str) -> Option<i32> {
        self.get(id).filter(|r| r.enabled).map(|r| r.priority)
    }
}

/// A candidate package version offered by a specific repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoCandidate<'a> {
    /// Source repository identifier.
    pub repo_id: &'a str,
    /// Source repository priority.
    pub repo_priority: i32,
    /// Package version offered.
    pub version: &'a Version,
}

/// Return the index of the preferred candidate using explicit priority ordering.
///
/// Ordering rules:
/// 1. Higher `repo_priority` wins (explicit repository priority overrides version).
/// 2. Higher `version` wins within equal priority.
/// 3. Lexicographically smaller `repo_id` breaks ties deterministically.
#[must_use]
pub fn select_preferred_index(candidates: &[RepoCandidate<'_>]) -> Option<usize> {
    candidates
        .iter()
        .enumerate()
        .max_by(|(_, a), (_, b)| {
            a.repo_priority
                .cmp(&b.repo_priority)
                .then_with(|| a.version.cmp(b.version))
                .then_with(|| b.repo_id.cmp(a.repo_id))
        })
        .map(|(idx, _)| idx)
}

/// Package metadata entry inside a repository index document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoIndexEntry {
    /// Package identifier.
    pub id: String,
    /// Human-readable display name.
    #[serde(default)]
    pub name: String,
    /// Package `SemVer` version.
    pub version: Version,
    /// Single primary category.
    #[serde(default)]
    pub primary_category: String,
    /// Searchable tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Relative target path inside the repository.
    #[serde(default)]
    pub target_path: String,
    /// Optional lowercase hex SHA-256 digest.
    #[serde(default)]
    pub sha256: Option<String>,
    /// Supported architectures (empty = architecture-independent).
    #[serde(default)]
    pub architectures: Vec<Arch>,
    /// Required shared-library ABIs.
    #[serde(default)]
    pub abi_requires: Vec<AbiRequirement>,
    /// Optional short summary / description.
    #[serde(default)]
    pub description: Option<String>,
    /// Optional author or publisher name.
    #[serde(default)]
    pub author: Option<String>,
    /// Optional SPDX license expression.
    #[serde(default)]
    pub license: Option<String>,
    /// Optional homepage URL (`https://` only).
    #[serde(default)]
    pub homepage: Option<String>,
    /// Optional source repository URL (`https://` only).
    #[serde(default)]
    pub source_code: Option<String>,
    /// Optional icon path or `https://` URL.
    #[serde(default)]
    pub icon: Option<String>,
    /// Optional screenshot paths or `https://` URLs.
    #[serde(default)]
    pub screenshots: Vec<String>,
    /// Optional changelog / release notes text or reference.
    #[serde(default)]
    pub changelog: Option<String>,
    /// Optional Unix timestamp in milliseconds when package was added.
    #[serde(default)]
    pub added_ms: Option<i64>,
    /// Optional Unix timestamp in milliseconds when package was last updated.
    #[serde(default)]
    pub last_updated_ms: Option<i64>,
    /// Optional minimum Android API level.
    #[serde(default)]
    pub min_sdk_version: Option<u32>,
}

const fn default_index_schema() -> u32 {
    1
}

/// Parsed JSON repository index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoIndex {
    /// Index schema version (currently `1`).
    #[serde(default = "default_index_schema")]
    pub schema: u32,
    /// Repository identifier that owns this index.
    pub repo_id: String,
    /// Package entries published by the repository.
    #[serde(default)]
    pub packages: Vec<RepoIndexEntry>,
}

/// Winning package entry after merging multiple repository indexes by priority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergedRepoEntry {
    /// Winning package entry.
    pub entry: RepoIndexEntry,
    /// Winning repository ID.
    pub repo_id: String,
    /// Priority of the winning repository.
    pub repo_priority: i32,
}

/// Parse and validate a JSON repository index.
///
/// # Errors
/// Returns [`EngineError::Json`] if JSON is malformed, or [`EngineError::InvalidRepoConfig`]
/// if `schema != 1`, `repo_id` is empty, or any entry has an empty package ID.
pub fn parse_repo_index(input: &str) -> Result<RepoIndex> {
    let index: RepoIndex = serde_json::from_str(input)?;
    if index.schema != 1 {
        return Err(EngineError::InvalidRepoConfig(format!(
            "unsupported repository index schema {}",
            index.schema
        )));
    }
    if index.repo_id.trim().is_empty() {
        return Err(EngineError::InvalidRepoConfig(
            "repository index repo_id must not be empty".into(),
        ));
    }
    for pkg in &index.packages {
        if pkg.id.trim().is_empty() {
            return Err(EngineError::InvalidRepoConfig(format!(
                "repository index '{}' contains an entry with an empty package id",
                index.repo_id
            )));
        }
    }
    Ok(index)
}

/// Merge multiple `(repo_priority, RepoIndex)` pairs into a single canonical list
/// sorted by package ID.
///
/// Conflict resolution per package ID:
/// 1. Higher `repo_priority` wins (even if a lower-priority repo has a newer version).
/// 2. Higher `version` wins within equal priority.
/// 3. Lexicographically smaller `repo_id` breaks any remaining tie.
#[must_use]
pub fn merge_indexes_by_priority(indexes: &[(i32, RepoIndex)]) -> Vec<MergedRepoEntry> {
    let mut winners: BTreeMap<String, MergedRepoEntry> = BTreeMap::new();
    for (priority, index) in indexes {
        for entry in &index.packages {
            let replace = match winners.get(&entry.id) {
                None => true,
                Some(current) => {
                    (*priority, &entry.version, std::cmp::Reverse(&index.repo_id))
                        > (
                            current.repo_priority,
                            &current.entry.version,
                            std::cmp::Reverse(&current.repo_id),
                        )
                }
            };
            if replace {
                winners.insert(
                    entry.id.clone(),
                    MergedRepoEntry {
                        entry: entry.clone(),
                        repo_id: index.repo_id.clone(),
                        repo_priority: *priority,
                    },
                );
            }
        }
    }
    winners.into_values().collect()
}
