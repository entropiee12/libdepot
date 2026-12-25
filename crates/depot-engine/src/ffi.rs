// SPDX-License-Identifier: GPL-3.0-or-later

//! C/JNI boundary readiness façade and high-level engine handle.
//!
//! `libdepot` enforces `#![forbid(unsafe_code)]`, so raw `extern "C"` / JNI
//! pointer conversions live in the Android frontend bridge crate inside the
//! `depot` repository (`rust/depot-jni`). This module provides the safe,
//! serializable façade that `depot-cli` and frontend bridges call directly.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::abi::Arch;
use crate::db::{ConfigPolicy, InstalledPackage, PackageHold};
use crate::error::Result;
use crate::tx::{PackagePayload, TransactionManager, TransactionSummary};

/// Engine ABI version exported to frontends (e.g. `depot.apk` and `depot-cli`).
pub const LIBDEPOT_ABI_VERSION: &str = "0.1.0";

/// Serializable summary of an installed package for JNI/FFI consumers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageSummaryDto {
    /// Package ID.
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Installed `SemVer` version string.
    pub version: String,
    /// Single primary category.
    pub primary_category: String,
    /// Searchable tags.
    pub tags: Vec<String>,
    /// Source repository ID.
    pub repo_id: String,
    /// Whether this package is currently held/pinned.
    pub held: bool,
}

/// Safe, panic-free façade handle wrapping a [`TransactionManager`] for frontends.
pub struct EngineHandle {
    tx: TransactionManager,
    host_arch: Arch,
}

impl EngineHandle {
    /// Create a new handle rooted at an explicit directory for the given host architecture.
    ///
    /// # Errors
    /// Returns an error if the isolated root state database cannot be opened.
    pub fn open(root: impl Into<PathBuf>, host_arch: Arch) -> Result<Self> {
        let tx = TransactionManager::open(root)?;
        Ok(Self { tx, host_arch })
    }

    /// Return the configured isolated root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        self.tx.root()
    }

    /// Return the host architecture configured for this engine handle.
    #[must_use]
    pub const fn host_arch(&self) -> Arch {
        self.host_arch
    }

    /// Return the repository-specific TUF trust datastore directory.
    #[must_use]
    pub fn repo_datastore_dir(&self, repo_id: &str) -> PathBuf {
        self.tx.repo_datastore_dir(repo_id)
    }

    /// List installed packages as JSON-serializable DTOs.
    ///
    /// # Errors
    /// Returns an error if reading the SQLite database fails.
    pub fn list_installed(&self) -> Result<Vec<PackageSummaryDto>> {
        let pkgs = self.tx.db().list_packages()?;
        let holds: std::collections::HashSet<String> = self
            .tx
            .db()
            .list_holds()?
            .into_iter()
            .map(|h| h.package_id)
            .collect();
        Ok(pkgs
            .into_iter()
            .map(|pkg| {
                let held = holds.contains(&pkg.id);
                PackageSummaryDto {
                    id: pkg.id,
                    name: pkg.name,
                    version: pkg.version,
                    primary_category: pkg.primary_category,
                    tags: pkg.tags,
                    repo_id: pkg.repo_id,
                    held,
                }
            })
            .collect())
    }

    /// Fetch full installed details for a single package ID.
    ///
    /// # Errors
    /// Returns an error if reading the SQLite database fails.
    pub fn get_installed(&self, package_id: &str) -> Result<Option<InstalledPackage>> {
        self.tx.db().get_package(package_id)
    }

    /// Install a package inside the isolated root.
    ///
    /// # Errors
    /// Returns an error on ownership conflicts, duplicate install, or I/O failure.
    pub fn install(&mut self, payload: &PackagePayload) -> Result<TransactionSummary> {
        self.tx.install(payload)
    }

    /// Upgrade an installed package inside the isolated root.
    ///
    /// # Errors
    /// Returns an error if held, missing, conflicting, or on I/O failure.
    pub fn upgrade(
        &mut self,
        payload: &PackagePayload,
        config_override: Option<ConfigPolicy>,
    ) -> Result<TransactionSummary> {
        self.tx.upgrade(payload, config_override)
    }

    /// Remove an installed package inside the isolated root.
    ///
    /// # Errors
    /// Returns an error if held, missing, or on I/O failure.
    pub fn remove(
        &mut self,
        package_id: &str,
        config_override: Option<ConfigPolicy>,
    ) -> Result<TransactionSummary> {
        self.tx.remove(package_id, config_override)
    }

    /// Place a hold/pin on `package_id`.
    ///
    /// # Errors
    /// Returns an error if the SQLite update fails.
    pub fn hold(&self, package_id: &str, reason: Option<&str>) -> Result<()> {
        self.tx.db().hold_package(package_id, reason)
    }

    /// Remove a hold/pin from `package_id`.
    ///
    /// # Errors
    /// Returns an error if the SQLite update fails.
    pub fn unhold(&self, package_id: &str) -> Result<bool> {
        self.tx.db().unhold_package(package_id)
    }

    /// List all held/pinned packages.
    ///
    /// # Errors
    /// Returns an error if reading the SQLite database fails.
    pub fn list_holds(&self) -> Result<Vec<PackageHold>> {
        self.tx.db().list_holds()
    }

    /// Persist a user-defined config preservation preference for `(package_id, rel_path)`.
    ///
    /// # Errors
    /// Returns an error if the SQLite update fails.
    pub fn set_config_pref(
        &self,
        package_id: &str,
        rel_path: &str,
        policy: ConfigPolicy,
    ) -> Result<()> {
        self.tx.db().set_config_pref(package_id, rel_path, policy)
    }

    /// Query a user-defined config preservation preference for `(package_id, rel_path)`.
    ///
    /// # Errors
    /// Returns an error if reading the SQLite database fails.
    pub fn get_config_pref(
        &self,
        package_id: &str,
        rel_path: &str,
    ) -> Result<Option<ConfigPolicy>> {
        self.tx.db().get_config_pref(package_id, rel_path)
    }

    /// Recover any interrupted transactions recorded in the state database.
    ///
    /// # Errors
    /// Returns an error if recovery fails.
    pub fn recover(&mut self) -> Result<Vec<String>> {
        self.tx.recover_interrupted_transactions()
    }

    /// Run SQLite `PRAGMA integrity_check` on the state database.
    ///
    /// # Errors
    /// Returns [`crate::error::EngineError::DatabaseIntegrity`] if corrupt.
    pub fn integrity_check(&self) -> Result<()> {
        self.tx.db().integrity_check()
    }
}
