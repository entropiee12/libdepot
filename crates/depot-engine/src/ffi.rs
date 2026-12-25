// SPDX-License-Identifier: GPL-3.0-or-later

//! C/JNI boundary readiness façade.
//!
//! `libdepot` enforces `#![forbid(unsafe_code)]`, so raw `extern "C"` / JNI
//! pointer conversions live in the Android frontend bridge crate inside the
//! `depot` repository (`rust/depot-jni`). This module provides the safe,
//! serializable façade that frontend bridges call directly.

use serde::{Deserialize, Serialize};

use crate::abi::Arch;
use crate::error::Result;
use crate::tx::TransactionManager;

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
}

/// Safe, panic-free façade handle wrapping a [`TransactionManager`] for frontend bridges.
pub struct EngineHandle {
    tx: TransactionManager,
    host_arch: Arch,
}

impl EngineHandle {
    /// Create a new handle rooted at an explicit directory for the given host architecture.
    ///
    /// # Errors
    /// Returns an error if the isolated root state database cannot be opened.
    pub fn open(root: impl Into<std::path::PathBuf>, host_arch: Arch) -> Result<Self> {
        let tx = TransactionManager::open(root)?;
        Ok(Self { tx, host_arch })
    }

    /// Return the host architecture configured for this engine handle.
    #[must_use]
    pub const fn host_arch(&self) -> Arch {
        self.host_arch
    }

    /// List installed packages as JSON-serializable DTOs.
    ///
    /// # Errors
    /// Returns an error if reading the SQLite database fails.
    pub fn list_installed(&self) -> Result<Vec<PackageSummaryDto>> {
        let ids = self.tx.db().list_package_ids()?;
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(pkg) = self.tx.db().get_package(&id)? {
                out.push(PackageSummaryDto {
                    id: pkg.id,
                    name: pkg.name,
                    version: pkg.version,
                    primary_category: pkg.primary_category,
                    tags: pkg.tags,
                    repo_id: pkg.repo_id,
                });
            }
        }
        Ok(out)
    }

    /// Recover any interrupted transactions recorded in the state database.
    ///
    /// # Errors
    /// Returns an error if recovery fails.
    pub fn recover(&mut self) -> Result<Vec<String>> {
        self.tx.recover_interrupted_transactions()
    }
}
