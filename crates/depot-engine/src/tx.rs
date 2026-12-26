// SPDX-License-Identifier: GPL-3.0-or-later

//! Isolated filesystem transactions with staging, exclusive file ownership,
//! hold enforcement, configuration preservation precedence, and rollback recovery.
//!
//! Every transaction operates strictly inside an explicitly configured `root`
//! directory (safe for tests and isolated installs; never assumes `/`).

use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::db::{
    ConfigPolicy, InstalledFileRecord, InstalledPackage, PackageDb, TransactionKind,
    TransactionRecord, TransactionState,
};
use crate::error::{EngineError, Result};
use crate::trust::compute_sha256;

/// A single file payload inside a package transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageFileEntry {
    /// Relative path inside the isolated root (e.g. `"bin/tool"` or `"etc/tool.conf"`).
    pub rel_path: String,
    /// Raw file contents.
    pub contents: Vec<u8>,
    /// Whether this file is declared as a configuration file in the manifest.
    pub is_config: bool,
    /// Package-declared preservation policy (`None` defaults to [`ConfigPolicy::Preserve`]).
    pub config_policy: Option<ConfigPolicy>,
}

/// Package payload submitted to [`TransactionManager::install`] or [`TransactionManager::upgrade`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackagePayload {
    /// Package identifier.
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// `SemVer` version string.
    pub version: String,
    /// Single primary category.
    pub primary_category: String,
    /// Searchable tags.
    pub tags: Vec<String>,
    /// Source repository ID.
    pub repo_id: String,
    /// Optional provided ABI name.
    pub abi_name: Option<String>,
    /// Optional provided ABI version.
    pub abi_version: Option<String>,
    /// Files carried by the package.
    pub files: Vec<PackageFileEntry>,
}

/// Per-file journal action persisted in SQLite so interrupted transactions can roll back safely.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalAction {
    /// Relative path in the target root.
    pub rel_path: String,
    /// Whether a previous file existed and was backed up before replacement/removal.
    pub had_backup: bool,
}

/// Summary returned after committing a transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionSummary {
    /// Unique transaction ID.
    pub tx_id: String,
    /// Package ID operated on.
    pub package_id: String,
    /// Config paths preserved untouched (e.g. user-modified files kept; `.dpknew` written if updated).
    pub preserved_configs: Vec<String>,
}

/// Manages isolated, journaled filesystem transactions under an explicit root directory.
pub struct TransactionManager {
    root: PathBuf,
    state_dir: PathBuf,
    db: PackageDb,
}

impl TransactionManager {
    /// Open (or initialize) a transaction manager rooted at `root`.
    ///
    /// State is stored inside `<root>/.depot/`.
    ///
    /// # Errors
    /// Returns an error if directories or the SQLite database cannot be created.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        let state_dir = root.join(".depot");
        fs::create_dir_all(state_dir.join("staging"))
            .map_err(|e| EngineError::io(&state_dir, e))?;
        fs::create_dir_all(state_dir.join("backup")).map_err(|e| EngineError::io(&state_dir, e))?;
        fs::create_dir_all(state_dir.join("trust")).map_err(|e| EngineError::io(&state_dir, e))?;
        fs::create_dir_all(state_dir.join("cache")).map_err(|e| EngineError::io(&state_dir, e))?;
        let db = PackageDb::open(&state_dir.join("state.db"))?;
        Ok(Self {
            root,
            state_dir,
            db,
        })
    }

    /// Borrow the underlying SQLite state database.
    #[must_use]
    pub const fn db(&self) -> &PackageDb {
        &self.db
    }

    /// Borrow the underlying SQLite state database mutably.
    pub fn db_mut(&mut self) -> &mut PackageDb {
        &mut self.db
    }

    /// Remove stale files inside `<root>/.depot/cache`, returning total bytes reclaimed.
    ///
    /// # Errors
    /// Returns [`EngineError::Io`] if directory traversal or removal fails.
    pub fn clean_cache(&self) -> Result<u64> {
        let cache_dir = self.state_dir.join("cache");
        if !cache_dir.exists() {
            return Ok(0);
        }
        let mut reclaimed = 0u64;
        for entry in fs::read_dir(&cache_dir).map_err(|e| EngineError::io(&cache_dir, e))? {
            let entry = entry.map_err(|e| EngineError::io(&cache_dir, e))?;
            let path = entry.path();
            reclaimed = reclaimed.saturating_add(dir_or_file_size(&path));
            if path.is_dir() {
                fs::remove_dir_all(&path).map_err(|e| EngineError::io(&path, e))?;
            } else {
                fs::remove_file(&path).map_err(|e| EngineError::io(&path, e))?;
            }
        }
        Ok(reclaimed)
    }

    /// Return the configured isolated root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Return the state directory (`<root>/.depot`).
    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Return the repository-specific TUF trust datastore directory.
    #[must_use]
    pub fn repo_datastore_dir(&self, repo_id: &str) -> PathBuf {
        self.state_dir.join("trust").join(repo_id)
    }

    /// Validate and normalize a relative target path so it cannot escape `self.root`.
    fn safe_target_path(&self, rel_path: &str) -> Result<PathBuf> {
        if rel_path.is_empty() || rel_path.starts_with('/') || rel_path.starts_with('\\') {
            return Err(EngineError::UnsafePath(format!(
                "path must be relative and non-empty: '{rel_path}'"
            )));
        }
        if rel_path.bytes().any(|b| b < 0x20) {
            return Err(EngineError::UnsafePath(format!(
                "control character in path: {rel_path:?}"
            )));
        }
        let rel = Path::new(rel_path);
        for comp in rel.components() {
            match comp {
                Component::Normal(_) => {}
                _ => {
                    return Err(EngineError::UnsafePath(format!(
                        "unsafe path component in '{rel_path}'"
                    )));
                }
            }
        }
        if rel_path == ".depot" || rel_path.starts_with(".depot/") {
            return Err(EngineError::UnsafePath(format!(
                "reserved internal path '{rel_path}'"
            )));
        }
        Ok(self.root.join(rel))
    }

    fn new_tx_id(kind: TransactionKind, package_id: &str) -> String {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0);
        let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        format!(
            "{}-{}-{nanos}-{seq}",
            kind.as_str(),
            package_id.replace('.', "_")
        )
    }

    fn check_not_held(&self, package_id: &str) -> Result<()> {
        if let Some(hold) = self.db.get_hold(package_id)? {
            return Err(EngineError::PackageHeld {
                package_id: hold.package_id,
                reason: hold.reason,
            });
        }
        Ok(())
    }

    /// Resolve effective config policy using strict precedence:
    /// explicit user setting (call override OR persisted DB preference) > package default > `Preserve`.
    fn effective_config_policy(
        &self,
        package_id: &str,
        rel_path: &str,
        call_override: Option<ConfigPolicy>,
        package_default: Option<ConfigPolicy>,
    ) -> Result<ConfigPolicy> {
        let user_pref = if call_override.is_some() {
            call_override
        } else {
            self.db.get_config_pref(package_id, rel_path)?
        };
        Ok(ConfigPolicy::resolve(user_pref, package_default))
    }

    /// Install a new package. Fails if already installed or if any file conflicts with another owner.
    ///
    /// # Errors
    /// Returns [`EngineError::PackageState`] if already installed,
    /// [`EngineError::OwnershipConflict`] if a file is owned by another package or already exists untracked,
    /// or [`EngineError::UnsafePath`] / [`EngineError::Io`] on filesystem errors.
    pub fn install(&mut self, payload: &PackagePayload) -> Result<TransactionSummary> {
        if self.db.get_package(&payload.id)?.is_some() {
            return Err(EngineError::PackageState(format!(
                "package '{}' is already installed; use upgrade",
                payload.id
            )));
        }
        self.apply_package(TransactionKind::Install, payload, None)
    }

    /// Upgrade an already-installed package, honoring holds and configuration preservation precedence.
    /// Downgrades are rejected by default; use [`Self::upgrade_with_options`] to allow them explicitly.
    ///
    /// # Errors
    /// Returns [`EngineError::PackageState`] if the package is not installed,
    /// [`EngineError::PackageHeld`] if the package is held,
    /// [`EngineError::DowngradeRejected`] if the incoming version is lower than installed,
    /// [`EngineError::OwnershipConflict`] if a new file collides with another package,
    /// or filesystem/DB errors.
    pub fn upgrade(
        &mut self,
        payload: &PackagePayload,
        config_override: Option<ConfigPolicy>,
    ) -> Result<TransactionSummary> {
        self.upgrade_with_options(payload, config_override, false)
    }

    /// Upgrade (or explicitly downgrade) an already-installed package.
    ///
    /// # Errors
    /// Returns [`EngineError::DowngradeRejected`] when `downgrade_allowed` is `false`
    /// and the incoming `SemVer` version is strictly lower than the installed version.
    pub fn upgrade_with_options(
        &mut self,
        payload: &PackagePayload,
        config_override: Option<ConfigPolicy>,
        downgrade_allowed: bool,
    ) -> Result<TransactionSummary> {
        self.check_not_held(&payload.id)?;
        let existing = self.db.get_package(&payload.id)?.ok_or_else(|| {
            EngineError::PackageState(format!(
                "package '{}' is not installed; cannot upgrade",
                payload.id
            ))
        })?;
        if !downgrade_allowed {
            if let (Ok(from_v), Ok(to_v)) = (
                semver::Version::parse(&existing.version),
                semver::Version::parse(&payload.version),
            ) {
                if to_v < from_v {
                    return Err(EngineError::DowngradeRejected {
                        package_id: payload.id.clone(),
                        from_version: existing.version,
                        to_version: payload.version.clone(),
                    });
                }
            }
        }
        self.apply_package(
            TransactionKind::Upgrade,
            payload,
            Some((&existing, config_override)),
        )
    }

    fn validate_incoming_files<'a>(&self, payload: &'a PackagePayload) -> Result<HashSet<&'a str>> {
        let mut seen = HashSet::new();
        for entry in &payload.files {
            let target = self.safe_target_path(&entry.rel_path)?;
            if !seen.insert(entry.rel_path.as_str()) {
                return Err(EngineError::Transaction(format!(
                    "duplicate file path '{}' in package '{}'",
                    entry.rel_path, payload.id
                )));
            }
            if let Some(owner) = self.db.file_owner(&entry.rel_path)? {
                if owner != payload.id {
                    return Err(EngineError::OwnershipConflict {
                        path: entry.rel_path.clone(),
                        owner,
                        requester: payload.id.clone(),
                    });
                }
            } else if target.exists() {
                let effective = self.effective_config_policy(
                    &payload.id,
                    &entry.rel_path,
                    None,
                    entry.config_policy,
                )?;
                if !(entry.is_config && effective == ConfigPolicy::Preserve) {
                    return Err(EngineError::OwnershipConflict {
                        path: entry.rel_path.clone(),
                        owner: "<untracked>".into(),
                        requester: payload.id.clone(),
                    });
                }
            }
        }
        Ok(seen)
    }

    fn commit_staged_files(
        &self,
        payload: &PackagePayload,
        staging_dir: &Path,
        backup_dir: &Path,
        config_override: Option<ConfigPolicy>,
    ) -> Result<(Vec<InstalledFileRecord>, Vec<String>)> {
        let mut preserved_configs = Vec::new();
        let mut installed_records = Vec::with_capacity(payload.files.len());

        for entry in &payload.files {
            let target = self.root.join(&entry.rel_path);
            let staged = staging_dir.join(&entry.rel_path);
            let backup = backup_dir.join(&entry.rel_path);
            let new_sha = compute_sha256(&entry.contents);

            if target.exists() {
                if let Some(parent) = backup.parent() {
                    fs::create_dir_all(parent).map_err(|e| EngineError::io(parent, e))?;
                }
                fs::copy(&target, &backup).map_err(|e| EngineError::io(&backup, e))?;
            }

            let effective_policy = if entry.is_config {
                self.effective_config_policy(
                    &payload.id,
                    &entry.rel_path,
                    config_override,
                    entry.config_policy,
                )?
            } else {
                ConfigPolicy::Preserve
            };

            let should_preserve =
                entry.is_config && effective_policy == ConfigPolicy::Preserve && target.exists();

            if should_preserve {
                let current_bytes = fs::read(&target).map_err(|e| EngineError::io(&target, e))?;
                if compute_sha256(&current_bytes) != new_sha {
                    let dpknew = self.root.join(format!("{}.dpknew", entry.rel_path));
                    if let Some(parent) = dpknew.parent() {
                        fs::create_dir_all(parent).map_err(|e| EngineError::io(parent, e))?;
                    }
                    fs::rename(&staged, &dpknew).map_err(|e| EngineError::io(&dpknew, e))?;
                }
                preserved_configs.push(entry.rel_path.clone());
            } else {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|e| EngineError::io(parent, e))?;
                }
                fs::rename(&staged, &target).map_err(|e| EngineError::io(&target, e))?;
            }

            installed_records.push(InstalledFileRecord {
                path: entry.rel_path.clone(),
                sha256: new_sha,
                is_config: entry.is_config,
                config_policy: effective_policy,
            });
        }
        Ok((installed_records, preserved_configs))
    }

    fn apply_package(
        &mut self,
        kind: TransactionKind,
        payload: &PackagePayload,
        existing_info: Option<(&InstalledPackage, Option<ConfigPolicy>)>,
    ) -> Result<TransactionSummary> {
        let seen = self.validate_incoming_files(payload)?;

        let tx_id = Self::new_tx_id(kind, &payload.id);
        let staging_dir = self.state_dir.join("staging").join(&tx_id);
        let backup_dir = self.state_dir.join("backup").join(&tx_id);
        fs::create_dir_all(&staging_dir).map_err(|e| EngineError::io(&staging_dir, e))?;
        fs::create_dir_all(&backup_dir).map_err(|e| EngineError::io(&backup_dir, e))?;

        let now = Utc::now();
        let mut all_actions: Vec<JournalAction> = payload
            .files
            .iter()
            .map(|f| JournalAction {
                rel_path: f.rel_path.clone(),
                had_backup: self.root.join(&f.rel_path).exists(),
            })
            .collect();
        let mut obsolete_paths = Vec::new();
        if let Some((old_pkg, _)) = existing_info {
            for old_file in &old_pkg.files {
                if !seen.contains(old_file.path.as_str()) {
                    obsolete_paths.push(old_file.clone());
                    all_actions.push(JournalAction {
                        rel_path: old_file.path.clone(),
                        had_backup: self.root.join(&old_file.path).exists(),
                    });
                }
            }
        }

        self.db.insert_transaction(&TransactionRecord {
            id: tx_id.clone(),
            kind,
            package_id: payload.id.clone(),
            from_version: existing_info.map(|(p, _)| p.version.clone()),
            to_version: Some(payload.version.clone()),
            state: TransactionState::Preparing,
            staging_dir: staging_dir.to_string_lossy().into_owned(),
            backup_dir: backup_dir.to_string_lossy().into_owned(),
            journal_json: serde_json::to_string(&all_actions)?,
            started_at: now.to_rfc3339(),
            updated_at: now.to_rfc3339(),
        })?;

        for entry in &payload.files {
            let staged_path = staging_dir.join(&entry.rel_path);
            if let Some(parent) = staged_path.parent() {
                fs::create_dir_all(parent).map_err(|e| EngineError::io(parent, e))?;
            }
            fs::write(&staged_path, &entry.contents)
                .map_err(|e| EngineError::io(&staged_path, e))?;
        }
        self.db
            .update_transaction_state(&tx_id, TransactionState::Staged, Utc::now())?;
        self.db
            .update_transaction_state(&tx_id, TransactionState::Applying, Utc::now())?;

        let config_override = existing_info.and_then(|(_, ov)| ov);
        let (installed_records, mut preserved_configs) =
            self.commit_staged_files(payload, &staging_dir, &backup_dir, config_override)?;

        for old_file in &obsolete_paths {
            let target = self.root.join(&old_file.path);
            let backup = backup_dir.join(&old_file.path);
            let effective_policy = self.effective_config_policy(
                &payload.id,
                &old_file.path,
                config_override,
                Some(old_file.config_policy),
            )?;
            if target.exists() {
                if old_file.is_config && effective_policy == ConfigPolicy::Preserve {
                    preserved_configs.push(old_file.path.clone());
                    continue;
                }
                if let Some(parent) = backup.parent() {
                    fs::create_dir_all(parent).map_err(|e| EngineError::io(parent, e))?;
                }
                fs::copy(&target, &backup).map_err(|e| EngineError::io(&backup, e))?;
                fs::remove_file(&target).map_err(|e| EngineError::io(&target, e))?;
            }
        }

        let installed = InstalledPackage {
            id: payload.id.clone(),
            name: payload.name.clone(),
            version: payload.version.clone(),
            primary_category: payload.primary_category.clone(),
            tags: payload.tags.clone(),
            repo_id: payload.repo_id.clone(),
            abi_name: payload.abi_name.clone(),
            abi_version: payload.abi_version.clone(),
            installed_at: Utc::now(),
            files: installed_records,
        };
        self.db.upsert_package(&installed)?;
        self.db
            .update_transaction_state(&tx_id, TransactionState::Committed, Utc::now())?;

        let _ = fs::remove_dir_all(&staging_dir);
        let _ = fs::remove_dir_all(&backup_dir);

        Ok(TransactionSummary {
            tx_id,
            package_id: payload.id.clone(),
            preserved_configs,
        })
    }

    /// Remove an installed package, honoring holds and configuration preservation precedence.
    ///
    /// # Errors
    /// Returns [`EngineError::PackageState`] if the package is not installed,
    /// [`EngineError::PackageHeld`] if the package is held,
    /// or filesystem/DB errors.
    pub fn remove(
        &mut self,
        package_id: &str,
        config_override: Option<ConfigPolicy>,
    ) -> Result<TransactionSummary> {
        self.check_not_held(package_id)?;
        let pkg = self.db.get_package(package_id)?.ok_or_else(|| {
            EngineError::PackageState(format!("package '{package_id}' is not installed"))
        })?;

        let tx_id = Self::new_tx_id(TransactionKind::Remove, package_id);
        let staging_dir = self.state_dir.join("staging").join(&tx_id);
        let backup_dir = self.state_dir.join("backup").join(&tx_id);
        fs::create_dir_all(&backup_dir).map_err(|e| EngineError::io(&backup_dir, e))?;

        let actions: Vec<JournalAction> = pkg
            .files
            .iter()
            .map(|f| JournalAction {
                rel_path: f.path.clone(),
                had_backup: self.root.join(&f.path).exists(),
            })
            .collect();
        let now = Utc::now();
        self.db.insert_transaction(&TransactionRecord {
            id: tx_id.clone(),
            kind: TransactionKind::Remove,
            package_id: package_id.to_string(),
            from_version: Some(pkg.version.clone()),
            to_version: None,
            state: TransactionState::Applying,
            staging_dir: staging_dir.to_string_lossy().into_owned(),
            backup_dir: backup_dir.to_string_lossy().into_owned(),
            journal_json: serde_json::to_string(&actions)?,
            started_at: now.to_rfc3339(),
            updated_at: now.to_rfc3339(),
        })?;

        let mut preserved_configs = Vec::new();
        for f in &pkg.files {
            let target = self.root.join(&f.path);
            let backup = backup_dir.join(&f.path);
            let effective_policy = if f.is_config {
                self.effective_config_policy(
                    package_id,
                    &f.path,
                    config_override,
                    Some(f.config_policy),
                )?
            } else {
                ConfigPolicy::Remove
            };
            if f.is_config && effective_policy == ConfigPolicy::Preserve {
                if target.exists() {
                    preserved_configs.push(f.path.clone());
                }
                continue;
            }
            if target.exists() {
                if let Some(parent) = backup.parent() {
                    fs::create_dir_all(parent).map_err(|e| EngineError::io(parent, e))?;
                }
                fs::copy(&target, &backup).map_err(|e| EngineError::io(&backup, e))?;
                fs::remove_file(&target).map_err(|e| EngineError::io(&target, e))?;
            }
        }

        self.db.delete_package(package_id)?;
        self.db
            .update_transaction_state(&tx_id, TransactionState::Committed, Utc::now())?;
        let _ = fs::remove_dir_all(&staging_dir);
        let _ = fs::remove_dir_all(&backup_dir);

        Ok(TransactionSummary {
            tx_id,
            package_id: package_id.to_string(),
            preserved_configs,
        })
    }

    /// Recover and roll back any interrupted (non-terminal) transactions found in SQLite.
    ///
    /// For each interrupted transaction:
    /// - Restores any backed-up file from `backup_dir` back to its target path.
    /// - Removes any newly created file that had no backup.
    /// - Cleans up staging/backup directories.
    /// - Marks the transaction as [`TransactionState::RolledBack`].
    ///
    /// Returns the IDs of recovered transactions.
    ///
    /// # Errors
    /// Returns an error if the journal is corrupt or file restoration fails.
    pub fn recover_interrupted_transactions(&mut self) -> Result<Vec<String>> {
        let interrupted = self.db.list_interrupted_transactions()?;
        let mut recovered = Vec::with_capacity(interrupted.len());

        for tx in interrupted {
            let actions: Vec<JournalAction> = serde_json::from_str(&tx.journal_json)?;
            let backup_dir = PathBuf::from(&tx.backup_dir);
            let staging_dir = PathBuf::from(&tx.staging_dir);

            for action in &actions {
                let target = self.safe_target_path(&action.rel_path)?;
                let backup = backup_dir.join(&action.rel_path);
                if action.had_backup && backup.exists() {
                    if let Some(parent) = target.parent() {
                        fs::create_dir_all(parent).map_err(|e| EngineError::io(parent, e))?;
                    }
                    fs::copy(&backup, &target).map_err(|e| EngineError::io(&target, e))?;
                } else if !action.had_backup && target.exists() {
                    fs::remove_file(&target).map_err(|e| EngineError::io(&target, e))?;
                }
            }

            let _ = fs::remove_dir_all(&staging_dir);
            let _ = fs::remove_dir_all(&backup_dir);
            self.db
                .update_transaction_state(&tx.id, TransactionState::RolledBack, Utc::now())?;
            recovered.push(tx.id);
        }

        Ok(recovered)
    }
}

fn dir_or_file_size(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_file() {
        return meta.len();
    }
    if meta.is_dir() {
        let mut total = 0u64;
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                total = total.saturating_add(dir_or_file_size(&entry.path()));
            }
        }
        return total;
    }
    0
}
