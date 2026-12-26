// SPDX-License-Identifier: GPL-3.0-or-later

//! SQLite package state database with exclusive file ownership, package holds,
//! user config preservation preferences, integrity checking, and transaction journal.

use std::collections::BTreeMap;
use std::path::Path;

use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::error::{EngineError, Result};

/// Policy governing how package-defined configuration files behave on upgrade/remove.
///
/// Precedence rule:
/// **explicit user setting > package default > [`ConfigPolicy::Preserve`] if undefined**.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigPolicy {
    /// Preserve existing user-modified config files (default).
    #[default]
    Preserve,
    /// Replace config files with the incoming package's version on upgrade.
    Replace,
    /// Remove config files on uninstall.
    Remove,
}

impl ConfigPolicy {
    /// Stable string representation stored in SQLite.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preserve => "preserve",
            Self::Replace => "replace",
            Self::Remove => "remove",
        }
    }

    /// Parse from the SQLite string representation.
    ///
    /// # Errors
    /// Returns [`EngineError::Transaction`] on unknown values.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "preserve" => Ok(Self::Preserve),
            "replace" => Ok(Self::Replace),
            "remove" => Ok(Self::Remove),
            other => Err(EngineError::Transaction(format!(
                "unknown config policy '{other}'"
            ))),
        }
    }

    /// Resolve effective config preservation policy using strict precedence:
    /// explicit user setting > package default > [`ConfigPolicy::Preserve`].
    #[must_use]
    pub fn resolve(user_override: Option<Self>, package_default: Option<Self>) -> Self {
        user_override.or(package_default).unwrap_or(Self::Preserve)
    }
}

/// Lifecycle state of a persisted filesystem transaction journal entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransactionState {
    /// Journal created, staging directory not yet populated.
    Preparing,
    /// All incoming files are written and verified in staging.
    Staged,
    /// Applying staged changes / backups to the target root.
    Applying,
    /// Transaction completed and recorded in package tables.
    Committed,
    /// Transaction aborted and rolled back to pre-transaction state.
    RolledBack,
}

impl TransactionState {
    /// Stable string representation stored in SQLite.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preparing => "preparing",
            Self::Staged => "staged",
            Self::Applying => "applying",
            Self::Committed => "committed",
            Self::RolledBack => "rolled_back",
        }
    }

    /// Parse from SQLite string.
    ///
    /// # Errors
    /// Returns [`EngineError::Transaction`] on unknown values.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "preparing" => Ok(Self::Preparing),
            "staged" => Ok(Self::Staged),
            "applying" => Ok(Self::Applying),
            "committed" => Ok(Self::Committed),
            "rolled_back" => Ok(Self::RolledBack),
            other => Err(EngineError::Transaction(format!(
                "unknown transaction state '{other}'"
            ))),
        }
    }

    /// Returns `true` for non-terminal states that require recovery on startup.
    #[must_use]
    pub const fn is_interrupted(self) -> bool {
        matches!(self, Self::Preparing | Self::Staged | Self::Applying)
    }
}

/// Kind of package transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransactionKind {
    /// Fresh package installation.
    Install,
    /// Upgrade (or downgrade) of an installed package.
    Upgrade,
    /// Removal of an installed package.
    Remove,
}

impl TransactionKind {
    /// Stable string stored in SQLite.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::Upgrade => "upgrade",
            Self::Remove => "remove",
        }
    }

    /// Parse from SQLite string.
    ///
    /// # Errors
    /// Returns [`EngineError::Transaction`] on unknown values.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "install" => Ok(Self::Install),
            "upgrade" => Ok(Self::Upgrade),
            "remove" => Ok(Self::Remove),
            other => Err(EngineError::Transaction(format!(
                "unknown transaction kind '{other}'"
            ))),
        }
    }
}

/// Metadata record for an installed package file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledFileRecord {
    /// Relative path inside the isolated target root (forward slashes, no leading `/`).
    pub path: String,
    /// SHA-256 hex digest of the installed file content as shipped by the package.
    pub sha256: String,
    /// Whether this path is a package-defined configuration file.
    pub is_config: bool,
    /// Preservation policy for configuration files.
    pub config_policy: ConfigPolicy,
}

/// Installed package record stored in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledPackage {
    /// Package ID (e.g. `"org.example.tool"`).
    pub id: String,
    /// Human-readable name.
    pub name: String,
    /// Installed `SemVer` version string.
    pub version: String,
    /// Single primary category.
    pub primary_category: String,
    /// Searchable tags associated with the package.
    pub tags: Vec<String>,
    /// Repository ID from which the package was installed.
    pub repo_id: String,
    /// Optional ABI name provided (e.g. `"libdepot"`).
    pub abi_name: Option<String>,
    /// Optional ABI version provided.
    pub abi_version: Option<String>,
    /// RFC-3339 installation timestamp.
    pub installed_at: DateTime<Utc>,
    /// Files exclusively owned by this package.
    pub files: Vec<InstalledFileRecord>,
}

/// Package hold/pin record stored in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageHold {
    /// Held package identifier.
    pub package_id: String,
    /// Optional human-readable hold reason.
    pub reason: Option<String>,
    /// RFC-3339 timestamp when the hold was created.
    pub created_at: String,
}

/// Persisted transaction journal row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionRecord {
    /// Unique transaction ID.
    pub id: String,
    /// Transaction kind (`install`, `upgrade`, `remove`).
    pub kind: TransactionKind,
    /// Target package ID.
    pub package_id: String,
    /// Previous version (for upgrades/removals).
    pub from_version: Option<String>,
    /// Target version (for installs/upgrades).
    pub to_version: Option<String>,
    /// Current state.
    pub state: TransactionState,
    /// Relative or absolute staging directory path.
    pub staging_dir: String,
    /// Relative or absolute backup directory path.
    pub backup_dir: String,
    /// Serialized list of relative paths touched during the transaction.
    pub journal_json: String,
    /// RFC-3339 start time.
    pub started_at: String,
    /// RFC-3339 last update time.
    pub updated_at: String,
}

/// Current SQLite schema version tracked via `PRAGMA user_version`.
pub const SCHEMA_USER_VERSION: u32 = 2;

/// Default SQLite `busy_timeout` in milliseconds for safe concurrent access.
pub const SQLITE_BUSY_TIMEOUT_MS: u64 = 5_000;

/// SQLite-backed state database for Depot.
pub struct PackageDb {
    conn: Connection,
}

impl PackageDb {
    /// Open (or create) a SQLite package database at `path` and run schema migrations.
    ///
    /// Configures `PRAGMA busy_timeout` and idempotently migrates `PRAGMA user_version`
    /// to [`SCHEMA_USER_VERSION`].
    ///
    /// # Errors
    /// Returns [`EngineError::Database`] if opening or initializing the database fails.
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        let db = Self { conn };
        db.init_schema()?;
        Ok(db)
    }

    /// Open an isolated in-memory database (useful for tests).
    ///
    /// # Errors
    /// Returns [`EngineError::Database`] if initialization fails.
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let db = Self { conn };
        db.init_schema()?;
        Ok(db)
    }

    /// Return the database's current `PRAGMA user_version`.
    ///
    /// # Errors
    /// Returns [`EngineError::Database`] on SQLite failure.
    pub fn schema_version(&self) -> Result<u32> {
        let v: u32 = self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))?;
        Ok(v)
    }

    fn init_schema(&self) -> Result<()> {
        self.conn
            .busy_timeout(std::time::Duration::from_millis(SQLITE_BUSY_TIMEOUT_MS))?;
        self.conn.execute_batch("PRAGMA foreign_keys = ON;")?;

        let mode: String = self
            .conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            let _ = self
                .conn
                .query_row("PRAGMA journal_mode = WAL", [], |r| r.get::<_, String>(0));
        }

        let current = self.schema_version()?;
        if current > SCHEMA_USER_VERSION {
            return Err(EngineError::DatabaseIntegrity(format!(
                "database schema version {current} is newer than supported {SCHEMA_USER_VERSION}"
            )));
        }
        if current < 1 {
            self.conn.execute_batch(
                r"
                CREATE TABLE IF NOT EXISTS packages (
                    id               TEXT PRIMARY KEY,
                    name             TEXT NOT NULL,
                    version          TEXT NOT NULL,
                    primary_category TEXT NOT NULL,
                    repo_id          TEXT NOT NULL,
                    abi_name         TEXT,
                    abi_version      TEXT,
                    installed_at     TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS package_tags (
                    package_id TEXT NOT NULL,
                    tag        TEXT NOT NULL,
                    PRIMARY KEY (package_id, tag),
                    FOREIGN KEY (package_id) REFERENCES packages(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS package_files (
                    path          TEXT PRIMARY KEY,
                    package_id    TEXT NOT NULL,
                    sha256        TEXT NOT NULL,
                    is_config     INTEGER NOT NULL DEFAULT 0,
                    config_policy TEXT NOT NULL DEFAULT 'preserve',
                    FOREIGN KEY (package_id) REFERENCES packages(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS package_holds (
                    package_id TEXT PRIMARY KEY,
                    reason     TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS config_preferences (
                    package_id TEXT NOT NULL,
                    path       TEXT NOT NULL,
                    policy     TEXT NOT NULL,
                    PRIMARY KEY (package_id, path)
                );

                CREATE TABLE IF NOT EXISTS transactions (
                    id           TEXT PRIMARY KEY,
                    kind         TEXT NOT NULL,
                    package_id   TEXT NOT NULL,
                    from_version TEXT,
                    to_version   TEXT,
                    state        TEXT NOT NULL,
                    staging_dir  TEXT NOT NULL,
                    backup_dir   TEXT NOT NULL,
                    journal_json TEXT NOT NULL,
                    started_at   TEXT NOT NULL,
                    updated_at   TEXT NOT NULL
                );

                PRAGMA user_version = 1;
                ",
            )?;
        }
        if current < 2 {
            self.conn.execute_batch(
                r"
                ALTER TABLE packages ADD COLUMN explicitly_installed INTEGER NOT NULL DEFAULT 1;

                CREATE TABLE IF NOT EXISTS package_dependencies (
                    package_id    TEXT NOT NULL,
                    depends_on_id TEXT NOT NULL,
                    PRIMARY KEY (package_id, depends_on_id),
                    FOREIGN KEY (package_id) REFERENCES packages(id) ON DELETE CASCADE
                );

                PRAGMA user_version = 2;
                ",
            )?;
        }
        Ok(())
    }

    /// Run SQLite `PRAGMA integrity_check` and return an error if any inconsistency is found.
    ///
    /// # Errors
    /// Returns [`EngineError::DatabaseIntegrity`] if the database reports anything other than `"ok"`.
    pub fn integrity_check(&self) -> Result<()> {
        let mut stmt = self.conn.prepare("PRAGMA integrity_check")?;
        let results = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        if results.len() == 1 && results[0].eq_ignore_ascii_case("ok") {
            return Ok(());
        }
        Err(EngineError::DatabaseIntegrity(results.join("; ")))
    }

    /// Look up which installed package currently owns `rel_path`.
    ///
    /// # Errors
    /// Returns [`EngineError::Database`] on SQLite failure.
    pub fn file_owner(&self, rel_path: &str) -> Result<Option<String>> {
        let owner = self
            .conn
            .query_row(
                "SELECT package_id FROM package_files WHERE path = ?1",
                params![rel_path],
                |row| row.get(0),
            )
            .optional()?;
        Ok(owner)
    }

    /// Fetch an installed package record by ID, including tags and owned files.
    ///
    /// # Errors
    /// Returns [`EngineError::Database`] or [`EngineError::Transaction`] if corrupt.
    pub fn get_package(&self, id: &str) -> Result<Option<InstalledPackage>> {
        let row = self
            .conn
            .query_row(
                "SELECT id, name, version, primary_category, repo_id, abi_name, abi_version, installed_at
                 FROM packages WHERE id = ?1",
                params![id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, Option<String>>(6)?,
                        r.get::<_, String>(7)?,
                    ))
                },
            )
            .optional()?;

        let Some((id, name, version, primary_category, repo_id, abi_name, abi_version, ts_str)) =
            row
        else {
            return Ok(None);
        };

        let installed_at = DateTime::parse_from_rfc3339(&ts_str)
            .map_err(|e| EngineError::Transaction(format!("invalid installed_at timestamp: {e}")))?
            .with_timezone(&Utc);

        let mut tag_stmt = self
            .conn
            .prepare("SELECT tag FROM package_tags WHERE package_id = ?1 ORDER BY tag ASC")?;
        let tags = tag_stmt
            .query_map(params![&id], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        let mut file_stmt = self.conn.prepare(
            "SELECT path, sha256, is_config, config_policy
             FROM package_files WHERE package_id = ?1 ORDER BY path ASC",
        )?;
        let raw_files = file_stmt
            .query_map(params![&id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        let mut files = Vec::with_capacity(raw_files.len());
        for (path, sha256, is_config, policy_str) in raw_files {
            files.push(InstalledFileRecord {
                path,
                sha256,
                is_config: is_config != 0,
                config_policy: ConfigPolicy::parse(&policy_str)?,
            });
        }

        Ok(Some(InstalledPackage {
            id,
            name,
            version,
            primary_category,
            tags,
            repo_id,
            abi_name,
            abi_version,
            installed_at,
            files,
        }))
    }

    /// List all installed package IDs sorted alphabetically.
    ///
    /// # Errors
    /// Returns [`EngineError::Database`] on SQLite failure.
    pub fn list_package_ids(&self) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id FROM packages ORDER BY id ASC")?;
        let ids = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(ids)
    }

    /// List all installed package records sorted by ID.
    ///
    /// # Errors
    /// Returns [`EngineError::Database`] or [`EngineError::Transaction`] on corrupt data.
    pub fn list_packages(&self) -> Result<Vec<InstalledPackage>> {
        let ids = self.list_package_ids()?;
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(pkg) = self.get_package(&id)? {
                out.push(pkg);
            }
        }
        Ok(out)
    }

    /// Insert or replace an installed package record atomically, enforcing exclusive file ownership.
    ///
    /// # Errors
    /// Returns [`EngineError::OwnershipConflict`] if any file path is owned by a different package.
    pub fn upsert_package(&mut self, pkg: &InstalledPackage) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        for f in &pkg.files {
            let existing: Option<String> = tx
                .query_row(
                    "SELECT package_id FROM package_files WHERE path = ?1",
                    params![&f.path],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(owner) = existing {
                if owner != pkg.id {
                    return Err(EngineError::OwnershipConflict {
                        path: f.path.clone(),
                        owner,
                        requester: pkg.id.clone(),
                    });
                }
            }
        }

        tx.execute(
            "INSERT INTO packages (id, name, version, primary_category, repo_id, abi_name, abi_version, installed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
                 name = excluded.name,
                 version = excluded.version,
                 primary_category = excluded.primary_category,
                 repo_id = excluded.repo_id,
                 abi_name = excluded.abi_name,
                 abi_version = excluded.abi_version,
                 installed_at = excluded.installed_at",
            params![
                &pkg.id,
                &pkg.name,
                &pkg.version,
                &pkg.primary_category,
                &pkg.repo_id,
                &pkg.abi_name,
                &pkg.abi_version,
                pkg.installed_at.to_rfc3339(),
            ],
        )?;

        tx.execute(
            "DELETE FROM package_tags WHERE package_id = ?1",
            params![&pkg.id],
        )?;
        for tag in &pkg.tags {
            tx.execute(
                "INSERT OR IGNORE INTO package_tags (package_id, tag) VALUES (?1, ?2)",
                params![&pkg.id, tag],
            )?;
        }

        tx.execute(
            "DELETE FROM package_files WHERE package_id = ?1",
            params![&pkg.id],
        )?;
        for f in &pkg.files {
            tx.execute(
                "INSERT INTO package_files (path, package_id, sha256, is_config, config_policy)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    &f.path,
                    &pkg.id,
                    &f.sha256,
                    i64::from(f.is_config),
                    f.config_policy.as_str(),
                ],
            )?;
        }

        tx.commit()?;
        Ok(())
    }

    /// Remove a package record and its cascaded tags/files from SQLite.
    ///
    /// # Errors
    /// Returns [`EngineError::Database`] on SQLite failure.
    pub fn delete_package(&mut self, id: &str) -> Result<bool> {
        let affected = self
            .conn
            .execute("DELETE FROM packages WHERE id = ?1", params![id])?;
        Ok(affected > 0)
    }

    /// Set whether `package_id` was explicitly installed by the user (`true`) or
    /// pulled in automatically as a dependency (`false`).
    ///
    /// # Errors
    /// Returns [`EngineError::Database`] on SQLite failure.
    pub fn set_explicit(&self, package_id: &str, explicit: bool) -> Result<bool> {
        let affected = self.conn.execute(
            "UPDATE packages SET explicitly_installed = ?1 WHERE id = ?2",
            params![i64::from(explicit), package_id],
        )?;
        Ok(affected > 0)
    }

    /// Query whether `package_id` is marked as explicitly installed.
    ///
    /// # Errors
    /// Returns [`EngineError::Database`] on SQLite failure.
    pub fn is_explicit(&self, package_id: &str) -> Result<Option<bool>> {
        let val: Option<i64> = self
            .conn
            .query_row(
                "SELECT explicitly_installed FROM packages WHERE id = ?1",
                params![package_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(val.map(|v| v != 0))
    }

    /// Replace the recorded runtime dependency IDs for `package_id`.
    ///
    /// # Errors
    /// Returns [`EngineError::Database`] on SQLite failure.
    pub fn record_dependencies(&mut self, package_id: &str, deps: &[String]) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM package_dependencies WHERE package_id = ?1",
            params![package_id],
        )?;
        for dep in deps {
            tx.execute(
                "INSERT OR IGNORE INTO package_dependencies (package_id, depends_on_id) VALUES (?1, ?2)",
                params![package_id, dep],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Compute orphaned auto-installed packages not transitively required by any
    /// explicitly installed or held package. Returns IDs sorted alphabetically.
    ///
    /// # Errors
    /// Returns [`EngineError::Database`] on SQLite failure.
    pub fn plan_autoremove(&self) -> Result<Vec<String>> {
        let mut pkg_stmt = self
            .conn
            .prepare("SELECT id, explicitly_installed FROM packages ORDER BY id ASC")?;
        let pkgs = pkg_stmt
            .query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        let holds: std::collections::BTreeSet<String> = self
            .list_holds()?
            .into_iter()
            .map(|h| h.package_id)
            .collect();

        let mut dep_stmt = self
            .conn
            .prepare("SELECT package_id, depends_on_id FROM package_dependencies")?;
        let mut dep_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for row in
            dep_stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        {
            let (pkg, dep) = row?;
            dep_map.entry(pkg).or_default().push(dep);
        }

        // BFS from every explicit or held package to mark all reachable dependencies.
        let mut keep: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut stack: Vec<String> = pkgs
            .iter()
            .filter(|(id, explicit)| *explicit || holds.contains(id))
            .map(|(id, _)| id.clone())
            .collect();
        while let Some(curr) = stack.pop() {
            if !keep.insert(curr.clone()) {
                continue;
            }
            if let Some(deps) = dep_map.get(&curr) {
                for dep in deps {
                    if !keep.contains(dep) {
                        stack.push(dep.clone());
                    }
                }
            }
        }

        let orphans = pkgs
            .into_iter()
            .filter(|(id, explicit)| !explicit && !keep.contains(id))
            .map(|(id, _)| id)
            .collect();
        Ok(orphans)
    }

    /// Place a hold/pin on `package_id`, preventing upgrades or removals without explicit override.
    ///
    /// # Errors
    /// Returns [`EngineError::Database`] on SQLite failure.
    pub fn hold_package(&self, package_id: &str, reason: Option<&str>) -> Result<()> {
        self.conn.execute(
            "INSERT INTO package_holds (package_id, reason, created_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(package_id) DO UPDATE SET
                 reason = excluded.reason,
                 created_at = excluded.created_at",
            params![package_id, reason, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    /// Remove a hold/pin from `package_id`. Returns `true` if a hold existed.
    ///
    /// # Errors
    /// Returns [`EngineError::Database`] on SQLite failure.
    pub fn unhold_package(&self, package_id: &str) -> Result<bool> {
        let affected = self.conn.execute(
            "DELETE FROM package_holds WHERE package_id = ?1",
            params![package_id],
        )?;
        Ok(affected > 0)
    }

    /// Check whether `package_id` is currently held.
    ///
    /// # Errors
    /// Returns [`EngineError::Database`] on SQLite failure.
    pub fn get_hold(&self, package_id: &str) -> Result<Option<PackageHold>> {
        let hold = self
            .conn
            .query_row(
                "SELECT package_id, reason, created_at FROM package_holds WHERE package_id = ?1",
                params![package_id],
                |r| {
                    Ok(PackageHold {
                        package_id: r.get(0)?,
                        reason: r.get(1)?,
                        created_at: r.get(2)?,
                    })
                },
            )
            .optional()?;
        Ok(hold)
    }

    /// List all active package holds sorted by package ID.
    ///
    /// # Errors
    /// Returns [`EngineError::Database`] on SQLite failure.
    pub fn list_holds(&self) -> Result<Vec<PackageHold>> {
        let mut stmt = self.conn.prepare(
            "SELECT package_id, reason, created_at FROM package_holds ORDER BY package_id ASC",
        )?;
        let holds = stmt
            .query_map([], |r| {
                Ok(PackageHold {
                    package_id: r.get(0)?,
                    reason: r.get(1)?,
                    created_at: r.get(2)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(holds)
    }

    /// Return a map of held package IDs to their currently installed versions
    /// (for passing into [`crate::resolver::ResolveOptions::held_packages`]).
    ///
    /// # Errors
    /// Returns [`EngineError::Database`] on SQLite failure.
    pub fn held_installed_versions(&self) -> Result<BTreeMap<String, String>> {
        let mut stmt = self.conn.prepare(
            "SELECT p.id, p.version
             FROM package_holds h
             INNER JOIN packages p ON p.id = h.package_id
             ORDER BY p.id ASC",
        )?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows.into_iter().collect())
    }

    /// Persist an explicit user config preservation preference for `(package_id, rel_path)`.
    ///
    /// # Errors
    /// Returns [`EngineError::Database`] on SQLite failure.
    pub fn set_config_pref(
        &self,
        package_id: &str,
        rel_path: &str,
        policy: ConfigPolicy,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO config_preferences (package_id, path, policy)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(package_id, path) DO UPDATE SET policy = excluded.policy",
            params![package_id, rel_path, policy.as_str()],
        )?;
        Ok(())
    }

    /// Retrieve an explicit user config preservation preference, if set.
    ///
    /// # Errors
    /// Returns [`EngineError::Database`] or [`EngineError::Transaction`] on corrupt data.
    pub fn get_config_pref(
        &self,
        package_id: &str,
        rel_path: &str,
    ) -> Result<Option<ConfigPolicy>> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT policy FROM config_preferences WHERE package_id = ?1 AND path = ?2",
                params![package_id, rel_path],
                |r| r.get(0),
            )
            .optional()?;
        raw.as_deref().map(ConfigPolicy::parse).transpose()
    }

    /// Remove a user config preference for `(package_id, rel_path)`.
    ///
    /// # Errors
    /// Returns [`EngineError::Database`] on SQLite failure.
    pub fn clear_config_pref(&self, package_id: &str, rel_path: &str) -> Result<bool> {
        let affected = self.conn.execute(
            "DELETE FROM config_preferences WHERE package_id = ?1 AND path = ?2",
            params![package_id, rel_path],
        )?;
        Ok(affected > 0)
    }

    /// Insert a new transaction journal record.
    ///
    /// # Errors
    /// Returns [`EngineError::Database`] on SQLite failure.
    pub fn insert_transaction(&self, record: &TransactionRecord) -> Result<()> {
        self.conn.execute(
            "INSERT INTO transactions
             (id, kind, package_id, from_version, to_version, state, staging_dir, backup_dir, journal_json, started_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                &record.id,
                record.kind.as_str(),
                &record.package_id,
                &record.from_version,
                &record.to_version,
                record.state.as_str(),
                &record.staging_dir,
                &record.backup_dir,
                &record.journal_json,
                &record.started_at,
                &record.updated_at,
            ],
        )?;
        Ok(())
    }

    /// Update a transaction journal record's state and timestamp.
    ///
    /// # Errors
    /// Returns [`EngineError::Database`] on SQLite failure.
    pub fn update_transaction_state(
        &self,
        tx_id: &str,
        state: TransactionState,
        updated_at: DateTime<Utc>,
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE transactions SET state = ?1, updated_at = ?2 WHERE id = ?3",
            params![state.as_str(), updated_at.to_rfc3339(), tx_id],
        )?;
        Ok(())
    }

    /// Fetch all interrupted (non-terminal) transactions for startup recovery.
    ///
    /// # Errors
    /// Returns [`EngineError::Database`] or [`EngineError::Transaction`] on corrupt state.
    pub fn list_interrupted_transactions(&self) -> Result<Vec<TransactionRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, kind, package_id, from_version, to_version, state, staging_dir, backup_dir, journal_json, started_at, updated_at
             FROM transactions
             WHERE state IN ('preparing', 'staged', 'applying')
             ORDER BY started_at ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, String>(9)?,
                    r.get::<_, String>(10)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        let mut out = Vec::with_capacity(rows.len());
        for (
            id,
            kind,
            package_id,
            from_version,
            to_version,
            state,
            staging_dir,
            backup_dir,
            journal_json,
            started_at,
            updated_at,
        ) in rows
        {
            out.push(TransactionRecord {
                id,
                kind: TransactionKind::parse(&kind)?,
                package_id,
                from_version,
                to_version,
                state: TransactionState::parse(&state)?,
                staging_dir,
                backup_dir,
                journal_json,
                started_at,
                updated_at,
            });
        }
        Ok(out)
    }
}
