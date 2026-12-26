// SPDX-License-Identifier: GPL-3.0-or-later

//! Wave 1 tests: schema migration v1->v2, autoremove, downgrade rejection/allow,
//! cache cleanup, disk space check, `ProgressEvent` hook, `PackageBackend`, and F-Droid v2 adapter.

use std::fs;
use std::sync::{Arc, Mutex};

use semver::Version;
use tempfile::TempDir;
use url::Url;

use depot_engine::abi::Arch;
use depot_engine::backends::{BackendCapability, IsolatedDpkBackend, PackageBackend};
use depot_engine::db::{PackageDb, SCHEMA_USER_VERSION};
use depot_engine::error::EngineError;
use depot_engine::fdroid::parse_fdroid_index_v2;
use depot_engine::ffi::{EngineHandle, ProgressEvent};
use depot_engine::tx::{PackageFileEntry, PackagePayload, TransactionManager};

fn pkg(id: &str, version: &str) -> PackagePayload {
    PackagePayload {
        id: id.into(),
        name: id.into(),
        version: version.into(),
        primary_category: "tools".into(),
        tags: vec![],
        repo_id: "official".into(),
        abi_name: None,
        abi_version: None,
        files: vec![PackageFileEntry {
            rel_path: format!("bin/{}", id.replace('.', "_")),
            contents: b"data".to_vec(),
            is_config: false,
            config_policy: None,
        }],
    }
}

#[test]
fn sqlite_migrates_v1_to_v2_and_backfills_explicit() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("state.db");

    // Seed a real v1 schema database with one pre-existing package.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            r"
            CREATE TABLE packages (
                id               TEXT PRIMARY KEY,
                name             TEXT NOT NULL,
                version          TEXT NOT NULL,
                primary_category TEXT NOT NULL,
                repo_id          TEXT NOT NULL,
                abi_name         TEXT,
                abi_version      TEXT,
                installed_at     TEXT NOT NULL
            );
            CREATE TABLE package_tags (
                package_id TEXT NOT NULL,
                tag        TEXT NOT NULL,
                PRIMARY KEY (package_id, tag)
            );
            CREATE TABLE package_files (
                path          TEXT PRIMARY KEY,
                package_id    TEXT NOT NULL,
                sha256        TEXT NOT NULL,
                is_config     INTEGER NOT NULL DEFAULT 0,
                config_policy TEXT NOT NULL DEFAULT 'preserve'
            );
            CREATE TABLE package_holds (
                package_id TEXT PRIMARY KEY,
                reason     TEXT,
                created_at TEXT NOT NULL
            );
            CREATE TABLE config_preferences (
                package_id TEXT NOT NULL,
                path       TEXT NOT NULL,
                policy     TEXT NOT NULL,
                PRIMARY KEY (package_id, path)
            );
            CREATE TABLE transactions (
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
            INSERT INTO packages VALUES (
                'org.legacy.app', 'Legacy', '1.0.0', 'tools', 'official', NULL, NULL, '2026-01-01T00:00:00Z'
            );
            PRAGMA user_version = 1;
            ",
        )
        .unwrap();
    }

    let db = PackageDb::open(&db_path).unwrap();
    assert_eq!(db.schema_version().unwrap(), SCHEMA_USER_VERSION);
    assert_eq!(SCHEMA_USER_VERSION, 2);
    assert_eq!(db.is_explicit("org.legacy.app").unwrap(), Some(true));
    assert_eq!(db.plan_autoremove().unwrap(), Vec::<String>::new());
    db.integrity_check().unwrap();
}

#[test]
fn autoremove_finds_only_unneeded_auto_installed_packages() {
    let dir = TempDir::new().unwrap();
    let mut handle = EngineHandle::open(dir.path(), Arch::Arm64).unwrap();

    handle.install(&pkg("org.app.main", "1.0.0")).unwrap();
    handle.install(&pkg("org.lib.needed", "1.0.0")).unwrap();
    handle.install(&pkg("org.lib.held", "1.0.0")).unwrap();
    handle.install(&pkg("org.lib.orphan", "1.0.0")).unwrap();

    handle.set_explicit("org.lib.needed", false).unwrap();
    handle.set_explicit("org.lib.held", false).unwrap();
    handle.set_explicit("org.lib.orphan", false).unwrap();
    handle.hold("org.lib.held", Some("keep")).unwrap();
    handle
        .record_dependencies("org.app.main", &["org.lib.needed".into()])
        .unwrap();

    assert_eq!(handle.plan_autoremove().unwrap(), vec!["org.lib.orphan"]);
}

#[test]
fn downgrade_rejected_by_default_and_allowed_when_opted_in() {
    let dir = TempDir::new().unwrap();
    let mut handle = EngineHandle::open(dir.path(), Arch::Arm64).unwrap();

    handle.install(&pkg("org.example.tool", "2.0.0")).unwrap();
    let err = handle
        .upgrade(&pkg("org.example.tool", "1.0.0"), None)
        .unwrap_err();
    assert!(
        matches!(err, EngineError::DowngradeRejected { .. }),
        "got {err}"
    );

    handle
        .upgrade_with_options(&pkg("org.example.tool", "1.0.0"), None, true)
        .unwrap();
    assert_eq!(
        handle.info("org.example.tool").unwrap().unwrap().version,
        "1.0.0"
    );
}

#[test]
fn clean_cache_disk_space_and_progress_events() {
    let dir = TempDir::new().unwrap();
    let mut handle = EngineHandle::open(dir.path(), Arch::Arm64).unwrap();

    let events: Arc<Mutex<Vec<ProgressEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&events);
    handle.set_progress_callback(Some(Box::new(move |ev| {
        sink.lock().unwrap().push(ev);
    })));

    let cache_dir = dir.path().join(".depot/cache");
    fs::create_dir_all(cache_dir.join("sub")).unwrap();
    fs::write(cache_dir.join("a.dpk"), vec![0u8; 128]).unwrap();
    fs::write(cache_dir.join("sub/b.tmp"), vec![0u8; 64]).unwrap();

    let reclaimed = handle.clean_cache().unwrap();
    assert_eq!(reclaimed, 192);
    assert!(dir.path().join(".depot/state.db").exists());

    let space = handle.check_disk_space(1024);
    assert!(space.sufficient);

    handle.install(&pkg("org.example.ev", "1.0.0")).unwrap();
    let recorded = events.lock().unwrap();
    assert!(recorded.iter().any(|e| matches!(
        e,
        ProgressEvent::CacheCleaned {
            bytes_reclaimed: 192
        }
    )));
    assert!(recorded
        .iter()
        .any(|e| matches!(e, ProgressEvent::TransactionStarted { .. })));
    assert!(recorded
        .iter()
        .any(|e| matches!(e, ProgressEvent::TransactionCompleted { .. })));
}

#[test]
fn default_isolated_backend_implements_trait() {
    let dir = TempDir::new().unwrap();
    let mut tx = TransactionManager::open(dir.path()).unwrap();
    let mut backend = IsolatedDpkBackend::new(&mut tx);

    assert_eq!(backend.id(), "dpk-isolated");
    let caps = backend.capabilities();
    assert!(
        caps.supports(BackendCapability::AtomicStaging)
            && caps.supports(BackendCapability::ConfigPreservation)
            && caps.supports(BackendCapability::ExclusiveOwnership)
            && caps.supports(BackendCapability::PackageHolds)
    );

    backend.install(&pkg("org.backend.app", "1.0.0")).unwrap();
    backend
        .upgrade(&pkg("org.backend.app", "1.1.0"), false)
        .unwrap();
    backend.remove("org.backend.app").unwrap();
}

#[test]
fn fdroid_index_v2_parses_and_rejects_http_or_bad_sha256() {
    let valid_sha = "a".repeat(64);
    let sample = format!(
        r#"{{
            "repo": {{ "address": "https://fdroid.example.org/repo" }},
            "packages": {{
                "org.fdroid.demo": {{
                    "metadata": {{
                        "name": {{ "en-US": "Demo App" }},
                        "categories": ["System", "Utilities"]
                    }},
                    "versions": {{
                        "v1": {{
                            "manifest": {{ "versionName": "1.2.3", "versionCode": 12 }},
                            "file": {{ "name": "/demo-1.2.3.apk", "sha256": "{valid_sha}", "size": 2048 }}
                        }}
                    }}
                }}
            }}
        }}"#
    );

    let https_url = Url::parse("https://fdroid.example.org/repo").unwrap();
    let index = parse_fdroid_index_v2("fdroid-test", &https_url, &sample).unwrap();
    assert_eq!(index.packages.len(), 1);
    assert_eq!(index.packages[0].id, "org.fdroid.demo");
    assert_eq!(index.packages[0].name, "Demo App");
    assert_eq!(index.packages[0].version, Version::new(1, 2, 3));
    assert_eq!(index.packages[0].primary_category, "System");
    assert_eq!(index.packages[0].tags, vec!["Utilities"]);
    assert_eq!(index.packages[0].target_path, "demo-1.2.3.apk");
    assert_eq!(
        index.packages[0].sha256.as_deref(),
        Some(valid_sha.as_str())
    );

    // Reject plaintext http:// repo URL.
    let insecure_url = Url::parse("http://insecure.example.org/repo").unwrap();
    assert!(matches!(
        parse_fdroid_index_v2("bad", &insecure_url, &sample),
        Err(EngineError::InvalidRepoConfig(_))
    ));

    // Reject malformed sha256 digest.
    let bad_sha = sample.replace(&valid_sha, "not-a-valid-sha");
    assert!(matches!(
        parse_fdroid_index_v2("bad", &https_url, &bad_sha),
        Err(EngineError::InvalidRepoConfig(_))
    ));

    // Reject path traversal and backslashes in F-Droid file.name.
    for evil in ["../evil.apk", "/../../etc/passwd", "dir\\\\evil.apk"] {
        let bad_path = sample.replace("/demo-1.2.3.apk", evil);
        assert!(
            matches!(
                parse_fdroid_index_v2("bad", &https_url, &bad_path),
                Err(EngineError::InvalidRepoConfig(_))
            ),
            "expected rejection for {evil}"
        );
    }
}
