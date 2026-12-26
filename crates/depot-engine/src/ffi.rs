// SPDX-License-Identifier: GPL-3.0-or-later

//! C/JNI boundary readiness façade and high-level engine handle.
//!
//! `libdepot` enforces `#![forbid(unsafe_code)]`, so raw `extern "C"` / JNI
//! pointer conversions live in the Android frontend bridge crate inside the
//! `depot` repository (`rust/depot-jni`). This module provides the safe,
//! serializable façade that `depot-cli` and frontend bridges call directly.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::abi::{check_abi_compatible, check_arch_compatible, AbiProvider, Arch};
use crate::db::{ConfigPolicy, InstalledPackage, PackageHold};
use crate::error::{EngineError, Result};
use crate::resolver::{resolve, PackageCandidate, ResolveOptions, ResolvedPackage};
use crate::trust::{TargetSummary, VerifiedRepository};
use crate::tx::{PackagePayload, TransactionManager, TransactionSummary};

/// Engine ABI version exported to frontends (e.g. `depot.apk` and `depot-cli`).
pub const LIBDEPOT_ABI_VERSION: &str = "0.1.0";

/// Structured progress event emitted during sync, download, install, upgrade,
/// remove, or cache-cleanup operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ProgressEvent {
    /// Repository synchronization started.
    SyncStarted {
        /// Repository identifier.
        repo_id: String,
    },
    /// Repository synchronization finished.
    SyncCompleted {
        /// Repository identifier.
        repo_id: String,
        /// Number of verified targets discovered.
        target_count: usize,
    },
    /// Package install/upgrade/remove started.
    TransactionStarted {
        /// Operation kind (`install`, `upgrade`, `remove`).
        kind: String,
        /// Target package identifier.
        package_id: String,
    },
    /// Package install/upgrade/remove finished.
    TransactionCompleted {
        /// Operation kind (`install`, `upgrade`, `remove`).
        kind: String,
        /// Target package identifier.
        package_id: String,
        /// Committed transaction ID.
        tx_id: String,
    },
    /// Cache cleanup finished.
    CacheCleaned {
        /// Bytes reclaimed inside `<root>/.depot/cache`.
        bytes_reclaimed: u64,
    },
}

/// Optional progress listener callback invoked by [`EngineHandle`] operations.
pub type ProgressCallback = Box<dyn Fn(ProgressEvent) + Send>;

/// Result of checking available disk space for an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskSpaceCheck {
    /// Minimum bytes requested.
    pub required_bytes: u64,
    /// Available bytes detected, if the platform reported it.
    pub available_bytes: Option<u64>,
    /// Whether the requirement is satisfied (conservative `true` when unknown).
    pub sufficient: bool,
}

/// Check available disk space at `path` against `required_bytes` without `unsafe`.
///
/// On Unix, parses `df -kP` output safely; if unavailable on a platform, returns
/// `available_bytes: None` and `sufficient: true`.
#[must_use]
pub fn check_disk_space(path: &Path, required_bytes: u64) -> DiskSpaceCheck {
    #[cfg(unix)]
    {
        if let Ok(out) = std::process::Command::new("df")
            .arg("-kP")
            .arg(path)
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                if let Some(line) = text.lines().nth(1) {
                    if let Some(avail_kb) = line
                        .split_whitespace()
                        .nth(3)
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        let avail_bytes = avail_kb.saturating_mul(1024);
                        return DiskSpaceCheck {
                            required_bytes,
                            available_bytes: Some(avail_bytes),
                            sufficient: avail_bytes >= required_bytes,
                        };
                    }
                }
            }
        }
    }
    let _ = path;
    DiskSpaceCheck {
        required_bytes,
        available_bytes: None,
        sufficient: true,
    }
}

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

/// Planned upgrade entry returned by [`EngineHandle::plan_upgrade_all`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeCandidate {
    /// Package identifier.
    pub package_id: String,
    /// Currently installed `SemVer` version.
    pub from_version: Version,
    /// Target upgraded `SemVer` version.
    pub to_version: Version,
    /// Winning repository ID providing `to_version`.
    pub repo_id: String,
}

/// Safe, panic-free façade handle wrapping a [`TransactionManager`] for frontends.
///
/// Includes a cooperative cancellation flag (`Arc<AtomicBool>`) that callers can
/// share across threads (e.g. Android UI cancelling a background sync or install).
pub struct EngineHandle {
    tx: TransactionManager,
    host_arch: Arch,
    cancel_flag: Arc<AtomicBool>,
    progress_cb: Option<ProgressCallback>,
}

impl EngineHandle {
    /// Create a new handle rooted at an explicit directory for the given host architecture.
    ///
    /// # Errors
    /// Returns an error if the isolated root state database cannot be opened.
    pub fn open(root: impl Into<PathBuf>, host_arch: Arch) -> Result<Self> {
        let tx = TransactionManager::open(root)?;
        Ok(Self {
            tx,
            host_arch,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            progress_cb: None,
        })
    }

    /// Install an optional callback invoked with structured [`ProgressEvent`] updates.
    pub fn set_progress_callback(&mut self, cb: Option<ProgressCallback>) {
        self.progress_cb = cb;
    }

    fn emit(&self, event: ProgressEvent) {
        if let Some(cb) = &self.progress_cb {
            cb(event);
        }
    }

    /// Return a cloneable handle to the cooperative cancellation flag.
    #[must_use]
    pub fn cancel_token(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancel_flag)
    }

    /// Request cancellation of the next/in-progress cancellable operation.
    pub fn cancel(&self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
    }

    /// Reset the cancellation flag back to `false`.
    pub fn reset_cancel(&self) {
        self.cancel_flag.store(false, Ordering::SeqCst);
    }

    /// Return whether cancellation has been requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancel_flag.load(Ordering::SeqCst)
    }

    fn check_cancelled(&self) -> Result<()> {
        if self.is_cancelled() {
            return Err(EngineError::Cancelled);
        }
        Ok(())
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

    /// Remove stale files inside `<root>/.depot/cache`, returning bytes reclaimed.
    ///
    /// # Errors
    /// Returns [`EngineError::Io`] on filesystem failure.
    pub fn clean_cache(&self) -> Result<u64> {
        let reclaimed = self.tx.clean_cache()?;
        self.emit(ProgressEvent::CacheCleaned {
            bytes_reclaimed: reclaimed,
        });
        Ok(reclaimed)
    }

    /// Check available disk space inside the isolated root.
    #[must_use]
    pub fn check_disk_space(&self, required_bytes: u64) -> DiskSpaceCheck {
        check_disk_space(self.tx.root(), required_bytes)
    }

    /// Synchronize and verify a TUF repository using [`tough`], returning its verified targets.
    ///
    /// # Errors
    /// Returns [`EngineError::Cancelled`] if cancelled, or any TUF verification/transport error.
    pub fn sync_repo(
        &self,
        repo_id: &str,
        metadata_base_url: Url,
        targets_base_url: Url,
        trusted_root_bytes: &[u8],
    ) -> Result<Vec<TargetSummary>> {
        self.check_cancelled()?;
        self.emit(ProgressEvent::SyncStarted {
            repo_id: repo_id.to_string(),
        });
        let datastore = self.repo_datastore_dir(repo_id);
        let repo = VerifiedRepository::load_blocking(
            repo_id,
            metadata_base_url,
            targets_base_url,
            trusted_root_bytes,
            &datastore,
        )?;
        self.check_cancelled()?;
        let targets = repo.targets();
        self.emit(ProgressEvent::SyncCompleted {
            repo_id: repo_id.to_string(),
            target_count: targets.len(),
        });
        Ok(targets)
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

    /// Search installed packages by case-insensitive substring match against ID, name,
    /// primary category, or tags.
    ///
    /// # Errors
    /// Returns an error if reading the SQLite database fails.
    pub fn search_installed(&self, query: &str) -> Result<Vec<PackageSummaryDto>> {
        let q = query.trim().to_ascii_lowercase();
        let all = self.list_installed()?;
        if q.is_empty() {
            return Ok(all);
        }
        Ok(all
            .into_iter()
            .filter(|p| {
                p.id.to_ascii_lowercase().contains(&q)
                    || p.name.to_ascii_lowercase().contains(&q)
                    || p.primary_category.to_ascii_lowercase().contains(&q)
                    || p.tags.iter().any(|t| t.to_ascii_lowercase().contains(&q))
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

    /// Alias for [`Self::get_installed`] for concise frontend calls.
    ///
    /// # Errors
    /// Returns an error if reading the SQLite database fails.
    pub fn info(&self, package_id: &str) -> Result<Option<InstalledPackage>> {
        self.get_installed(package_id)
    }

    /// Mark an installed package as explicitly installed (`true`) or auto-installed (`false`).
    ///
    /// # Errors
    /// Returns an error if the SQLite update fails.
    pub fn set_explicit(&self, package_id: &str, explicit: bool) -> Result<bool> {
        self.tx.db().set_explicit(package_id, explicit)
    }

    /// Record runtime dependency IDs for an installed package (used by [`Self::plan_autoremove`]).
    ///
    /// # Errors
    /// Returns an error if the SQLite update fails.
    pub fn record_dependencies(&mut self, package_id: &str, deps: &[String]) -> Result<()> {
        self.tx.db_mut().record_dependencies(package_id, deps)
    }

    /// Compute orphaned auto-installed packages not required by any explicit or held package.
    ///
    /// # Errors
    /// Returns an error if reading the SQLite database fails.
    pub fn plan_autoremove(&self) -> Result<Vec<String>> {
        self.tx.db().plan_autoremove()
    }

    /// Generate a dependency resolution plan honoring host architecture, available ABIs,
    /// and currently held packages in SQLite.
    ///
    /// # Errors
    /// Returns [`EngineError::Cancelled`] if cancelled, or [`EngineError::ResolutionFailed`]
    /// if no valid solution exists.
    pub fn plan(
        &self,
        candidates: &[PackageCandidate],
        requests: &[(String, VersionReq)],
        available_abis: Vec<AbiProvider>,
    ) -> Result<Vec<ResolvedPackage>> {
        self.check_cancelled()?;
        let held_raw = self.tx.db().held_installed_versions()?;
        let mut held_packages = std::collections::BTreeMap::new();
        for (id, ver_str) in held_raw {
            held_packages.insert(id, Version::parse(&ver_str)?);
        }
        let options = ResolveOptions {
            host_arch: Some(self.host_arch),
            available_abis,
            enabled_optional: std::collections::BTreeMap::new(),
            held_packages,
        };
        resolve(candidates, requests, &options)
    }

    /// Compute an upgrade plan across all installed packages while honoring SQLite
    /// `package_holds`, host architecture compatibility, and ABI constraints.
    ///
    /// # Errors
    /// Returns [`EngineError::Cancelled`] if cancelled, [`EngineError::Semver`] if an
    /// installed version string is invalid, or [`EngineError::Database`] on SQLite failure.
    pub fn plan_upgrade_all(
        &self,
        installed: &[InstalledPackage],
        candidates: &[PackageCandidate],
        available_abis: &[AbiProvider],
    ) -> Result<Vec<UpgradeCandidate>> {
        self.check_cancelled()?;
        let held = self.tx.db().held_installed_versions()?;

        let mut best: std::collections::BTreeMap<&str, &PackageCandidate> =
            std::collections::BTreeMap::new();
        for cand in candidates {
            if check_arch_compatible(&cand.architectures, self.host_arch).is_err() {
                continue;
            }
            let abi_ok = cand.abi_requires.iter().all(|req| {
                available_abis
                    .iter()
                    .any(|prov| check_abi_compatible(prov, req).is_ok())
            });
            if !abi_ok {
                continue;
            }
            let replace = match best.get(cand.id.as_str()) {
                None => true,
                Some(current) => {
                    (
                        cand.repo_priority,
                        &cand.version,
                        std::cmp::Reverse(&cand.repo_id),
                    ) > (
                        current.repo_priority,
                        &current.version,
                        std::cmp::Reverse(&current.repo_id),
                    )
                }
            };
            if replace {
                best.insert(cand.id.as_str(), cand);
            }
        }

        let mut upgrades = Vec::new();
        for pkg in installed {
            if held.contains_key(&pkg.id) {
                continue;
            }
            let Some(chosen) = best.get(pkg.id.as_str()) else {
                continue;
            };
            let current_ver = Version::parse(&pkg.version)?;
            if chosen.version > current_ver {
                upgrades.push(UpgradeCandidate {
                    package_id: pkg.id.clone(),
                    from_version: current_ver,
                    to_version: chosen.version.clone(),
                    repo_id: chosen.repo_id.clone(),
                });
            }
        }
        upgrades.sort_by(|a, b| a.package_id.cmp(&b.package_id));
        Ok(upgrades)
    }

    /// Install a package inside the isolated root.
    ///
    /// # Errors
    /// Returns an error if cancelled, on ownership conflicts, duplicate install, or I/O failure.
    pub fn install(&mut self, payload: &PackagePayload) -> Result<TransactionSummary> {
        self.check_cancelled()?;
        self.emit(ProgressEvent::TransactionStarted {
            kind: "install".into(),
            package_id: payload.id.clone(),
        });
        let summary = self.tx.install(payload)?;
        self.emit(ProgressEvent::TransactionCompleted {
            kind: "install".into(),
            package_id: payload.id.clone(),
            tx_id: summary.tx_id.clone(),
        });
        Ok(summary)
    }

    /// Upgrade an installed package inside the isolated root (rejects downgrades by default).
    ///
    /// # Errors
    /// Returns an error if cancelled, held, missing, downgrade rejected, conflicting, or on I/O failure.
    pub fn upgrade(
        &mut self,
        payload: &PackagePayload,
        config_override: Option<ConfigPolicy>,
    ) -> Result<TransactionSummary> {
        self.upgrade_with_options(payload, config_override, false)
    }

    /// Upgrade (or explicitly downgrade) an installed package inside the isolated root.
    ///
    /// # Errors
    /// Returns [`EngineError::DowngradeRejected`] if `downgrade_allowed` is `false` and the
    /// target version is lower than the installed version.
    pub fn upgrade_with_options(
        &mut self,
        payload: &PackagePayload,
        config_override: Option<ConfigPolicy>,
        downgrade_allowed: bool,
    ) -> Result<TransactionSummary> {
        self.check_cancelled()?;
        self.emit(ProgressEvent::TransactionStarted {
            kind: "upgrade".into(),
            package_id: payload.id.clone(),
        });
        let summary = self
            .tx
            .upgrade_with_options(payload, config_override, downgrade_allowed)?;
        self.emit(ProgressEvent::TransactionCompleted {
            kind: "upgrade".into(),
            package_id: payload.id.clone(),
            tx_id: summary.tx_id.clone(),
        });
        Ok(summary)
    }

    /// Remove an installed package inside the isolated root.
    ///
    /// # Errors
    /// Returns an error if cancelled, held, missing, or on I/O failure.
    pub fn remove(
        &mut self,
        package_id: &str,
        config_override: Option<ConfigPolicy>,
    ) -> Result<TransactionSummary> {
        self.check_cancelled()?;
        self.emit(ProgressEvent::TransactionStarted {
            kind: "remove".into(),
            package_id: package_id.to_string(),
        });
        let summary = self.tx.remove(package_id, config_override)?;
        self.emit(ProgressEvent::TransactionCompleted {
            kind: "remove".into(),
            package_id: package_id.to_string(),
            tx_id: summary.tx_id.clone(),
        });
        Ok(summary)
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
    /// Returns [`EngineError::DatabaseIntegrity`] if corrupt.
    pub fn integrity_check(&self) -> Result<()> {
        self.tx.db().integrity_check()
    }

    /// Return the SQLite schema version (`PRAGMA user_version`).
    ///
    /// # Errors
    /// Returns an error if querying SQLite fails.
    pub fn schema_version(&self) -> Result<u32> {
        self.tx.db().schema_version()
    }
}
