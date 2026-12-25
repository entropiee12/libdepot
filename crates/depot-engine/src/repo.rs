// SPDX-License-Identifier: GPL-3.0-or-later

//! Repository configuration, explicit priority ordering, and multi-repo selection.

use semver::Version;
use serde::{Deserialize, Serialize};
use url::Url;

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
        if self.url.scheme() != "https" && self.url.scheme() != "file" {
            return Err(EngineError::InvalidRepoConfig(format!(
                "repository '{}' must use https or file URL scheme, got '{}'",
                self.id,
                self.url.scheme()
            )));
        }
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
