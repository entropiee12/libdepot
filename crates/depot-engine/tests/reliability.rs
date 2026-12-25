// SPDX-License-Identifier: GPL-3.0-or-later

//! Phase 6 reliability and stress tests for `depot-engine`.

use std::collections::BTreeMap;
use std::fs;
use std::thread;

use chrono::Utc;
use semver::{Version, VersionReq};
use tempfile::TempDir;

use depot_engine::abi::Arch;
use depot_engine::db::{
    PackageDb, TransactionKind, TransactionRecord, TransactionState, SCHEMA_USER_VERSION,
};
use depot_engine::error::EngineError;
use depot_engine::ffi::EngineHandle;
use depot_engine::repo::{select_preferred_index, RepoCandidate};
use depot_engine::resolver::{resolve, DependencySpec, PackageCandidate, ResolveOptions};
use depot_engine::tx::{JournalAction, PackageFileEntry, PackagePayload, TransactionManager};

#[test]
fn large_repo_index_and_55_node_dep_graph() {
    let mut candidates = Vec::with_capacity(600);

    // 500 unrelated catalog packages
    for i in 0..500u32 {
        candidates.push(PackageCandidate {
            id: format!("org.catalog.pkg-{i}"),
            version: Version::new(1, u64::from(i % 10), 0),
            repo_id: if i % 2 == 0 {
                "official".into()
            } else {
                "community".into()
            },
            repo_priority: if i % 2 == 0 { 100 } else { 10 },
            architectures: vec![Arch::Arm64, Arch::X86_64],
            abi_requires: vec![],
            provides: vec![],
            replaces: vec![],
            dependencies: vec![],
            conflicts: vec![],
        });
    }

    // 55-node dependency chain: node-54 -> node-53 -> ... -> node-0
    for i in 0..55u32 {
        let deps = if i > 0 {
            vec![DependencySpec {
                package_id: format!("org.chain.node-{}", i - 1),
                version_req: VersionReq::parse("^1.0.0").unwrap(),
                optional: false,
            }]
        } else {
            vec![]
        };
        candidates.push(PackageCandidate {
            id: format!("org.chain.node-{i}"),
            version: Version::new(1, 0, 0),
            repo_id: "official".into(),
            repo_priority: 100,
            architectures: vec![Arch::Arm64],
            abi_requires: vec![],
            provides: vec![],
            replaces: vec![],
            dependencies: deps,
            conflicts: vec![],
        });
    }

    let opts = ResolveOptions {
        host_arch: Some(Arch::Arm64),
        available_abis: vec![],
        enabled_optional: BTreeMap::new(),
        held_packages: BTreeMap::new(),
    };
    let solved = resolve(
        &candidates,
        &[(
            "org.chain.node-54".into(),
            VersionReq::parse("^1.0.0").unwrap(),
        )],
        &opts,
    )
    .unwrap();
    assert_eq!(solved.len(), 55);
    assert!(solved.iter().all(|p| p.repo_id == "official"));
}

#[test]
fn multi_repo_overlapping_priorities() {
    let v1 = Version::new(1, 0, 0);
    let v2 = Version::new(2, 0, 0);

    // Higher priority beats newer version
    let set1 = vec![
        RepoCandidate {
            repo_id: "community",
            repo_priority: 10,
            version: &v2,
        },
        RepoCandidate {
            repo_id: "official",
            repo_priority: 100,
            version: &v1,
        },
    ];
    assert_eq!(select_preferred_index(&set1), Some(1));

    // Equal priority picks higher version
    let set2 = vec![
        RepoCandidate {
            repo_id: "alpha",
            repo_priority: 50,
            version: &v1,
        },
        RepoCandidate {
            repo_id: "beta",
            repo_priority: 50,
            version: &v2,
        },
    ];
    assert_eq!(select_preferred_index(&set2), Some(1));

    // Equal priority & version breaks ties deterministically by repo_id asc
    let set3 = vec![
        RepoCandidate {
            repo_id: "z-repo",
            repo_priority: 50,
            version: &v1,
        },
        RepoCandidate {
            repo_id: "a-repo",
            repo_priority: 50,
            version: &v1,
        },
    ];
    assert_eq!(select_preferred_index(&set3), Some(1));
}

#[test]
fn sqlite_schema_user_version_migration_is_idempotent() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("state.db");

    {
        let db = PackageDb::open(&db_path).unwrap();
        assert_eq!(db.schema_version().unwrap(), SCHEMA_USER_VERSION);
        db.integrity_check().unwrap();
    }

    // Reopen is idempotent
    {
        let db = PackageDb::open(&db_path).unwrap();
        assert_eq!(db.schema_version().unwrap(), SCHEMA_USER_VERSION);
        db.integrity_check().unwrap();
    }

    // Future schema version fails closed with DatabaseIntegrity
    {
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        raw.execute_batch("PRAGMA user_version = 99;").unwrap();
    }
    let err = PackageDb::open(&db_path).err().unwrap();
    assert!(
        matches!(err, EngineError::DatabaseIntegrity(_)),
        "got {err}"
    );
}

#[test]
fn interrupted_mid_install_and_mid_upgrade_recovery() {
    let dir = TempDir::new().unwrap();
    let tx = TransactionManager::open(dir.path()).unwrap();

    // Mid-install crash: newly created file with had_backup = false must be removed.
    fs::create_dir_all(dir.path().join("bin")).unwrap();
    fs::write(dir.path().join("bin/partial-install"), b"junk").unwrap();
    let install_tx_id = "install-crash-1";
    let install_staging = dir.path().join(".depot/staging").join(install_tx_id);
    let install_backup = dir.path().join(".depot/backup").join(install_tx_id);
    fs::create_dir_all(&install_staging).unwrap();
    fs::create_dir_all(&install_backup).unwrap();

    let now = Utc::now().to_rfc3339();
    tx.db()
        .insert_transaction(&TransactionRecord {
            id: install_tx_id.into(),
            kind: TransactionKind::Install,
            package_id: "org.example.partial".into(),
            from_version: None,
            to_version: Some("1.0.0".into()),
            state: TransactionState::Applying,
            staging_dir: install_staging.to_string_lossy().into_owned(),
            backup_dir: install_backup.to_string_lossy().into_owned(),
            journal_json: serde_json::to_string(&vec![JournalAction {
                rel_path: "bin/partial-install".into(),
                had_backup: false,
            }])
            .unwrap(),
            started_at: now.clone(),
            updated_at: now.clone(),
        })
        .unwrap();

    // Mid-upgrade crash: backed-up file must be restored.
    let upgrade_tx_id = "upgrade-crash-2";
    let upgrade_staging = dir.path().join(".depot/staging").join(upgrade_tx_id);
    let upgrade_backup = dir.path().join(".depot/backup").join(upgrade_tx_id);
    fs::create_dir_all(upgrade_backup.join("bin")).unwrap();
    fs::create_dir_all(&upgrade_staging).unwrap();
    fs::write(upgrade_backup.join("bin/tool"), b"v1-good").unwrap();
    fs::write(dir.path().join("bin/tool"), b"v2-corrupt").unwrap();

    tx.db()
        .insert_transaction(&TransactionRecord {
            id: upgrade_tx_id.into(),
            kind: TransactionKind::Upgrade,
            package_id: "org.example.tool".into(),
            from_version: Some("1.0.0".into()),
            to_version: Some("2.0.0".into()),
            state: TransactionState::Applying,
            staging_dir: upgrade_staging.to_string_lossy().into_owned(),
            backup_dir: upgrade_backup.to_string_lossy().into_owned(),
            journal_json: serde_json::to_string(&vec![JournalAction {
                rel_path: "bin/tool".into(),
                had_backup: true,
            }])
            .unwrap(),
            started_at: now.clone(),
            updated_at: now,
        })
        .unwrap();

    let mut handle = EngineHandle::open(dir.path(), Arch::Arm64).unwrap();
    let recovered = handle.recover().unwrap();
    assert_eq!(recovered.len(), 2);
    assert!(!dir.path().join("bin/partial-install").exists());
    assert_eq!(fs::read(dir.path().join("bin/tool")).unwrap(), b"v1-good");
    handle.integrity_check().unwrap();
}

#[test]
fn concurrent_engine_handles_with_busy_timeout() {
    let dir = TempDir::new().unwrap();
    // Pre-initialize DB schema once before concurrent workers open it.
    let _init = EngineHandle::open(dir.path(), Arch::Arm64).unwrap();

    let handles: Vec<_> = (0..6u32)
        .map(|i| {
            let root = dir.path().to_path_buf();
            thread::spawn(move || {
                let mut h = EngineHandle::open(&root, Arch::Arm64).unwrap();
                let payload = PackagePayload {
                    id: format!("org.concurrent.pkg-{i}"),
                    name: format!("Concurrent {i}"),
                    version: "1.0.0".into(),
                    primary_category: "tools".into(),
                    tags: vec!["parallel".into()],
                    repo_id: "official".into(),
                    abi_name: None,
                    abi_version: None,
                    files: vec![PackageFileEntry {
                        rel_path: format!("bin/c-{i}"),
                        contents: format!("payload-{i}").into_bytes(),
                        is_config: false,
                        config_policy: None,
                    }],
                };
                h.install(&payload).unwrap();
            })
        })
        .collect();

    for t in handles {
        t.join().unwrap();
    }

    let check = EngineHandle::open(dir.path(), Arch::Arm64).unwrap();
    assert_eq!(check.list_installed().unwrap().len(), 6);
    check.integrity_check().unwrap();
}

#[test]
fn cancellation_flag_and_high_level_helpers() {
    fn assert_send<T: Send>() {}
    assert_send::<EngineHandle>();

    let dir = TempDir::new().unwrap();
    let mut handle = EngineHandle::open(dir.path(), Arch::Arm64).unwrap();

    let payload = PackagePayload {
        id: "org.example.editor".into(),
        name: "Pocket Editor".into(),
        version: "1.0.0".into(),
        primary_category: "productivity".into(),
        tags: vec!["text".into(), "markdown".into()],
        repo_id: "official".into(),
        abi_name: None,
        abi_version: None,
        files: vec![PackageFileEntry {
            rel_path: "bin/editor".into(),
            contents: b"ed".to_vec(),
            is_config: false,
            config_policy: None,
        }],
    };
    handle.install(&payload).unwrap();
    assert_eq!(handle.search_installed("markdown").unwrap().len(), 1);
    assert_eq!(handle.search_installed("nomatch").unwrap().len(), 0);
    assert_eq!(
        handle.info("org.example.editor").unwrap().unwrap().version,
        "1.0.0"
    );

    // Cancellation stops operations cleanly until reset.
    let token = handle.cancel_token();
    assert!(!handle.is_cancelled());
    handle.cancel();
    assert!(token.load(std::sync::atomic::Ordering::SeqCst));
    assert!(matches!(
        handle.remove("org.example.editor", None),
        Err(EngineError::Cancelled)
    ));
    handle.reset_cancel();
    assert!(!handle.is_cancelled());

    // `plan()` respects SQLite holds.
    handle.hold("org.example.editor", Some("keep 1.0")).unwrap();
    let candidates = vec![
        PackageCandidate {
            id: "org.example.editor".into(),
            version: Version::new(1, 0, 0),
            repo_id: "official".into(),
            repo_priority: 100,
            architectures: vec![Arch::Arm64],
            abi_requires: vec![],
            provides: vec![],
            replaces: vec![],
            dependencies: vec![],
            conflicts: vec![],
        },
        PackageCandidate {
            id: "org.example.editor".into(),
            version: Version::new(2, 0, 0),
            repo_id: "official".into(),
            repo_priority: 100,
            architectures: vec![Arch::Arm64],
            abi_requires: vec![],
            provides: vec![],
            replaces: vec![],
            dependencies: vec![],
            conflicts: vec![],
        },
    ];
    let planned = handle
        .plan(
            &candidates,
            &[(
                "org.example.editor".into(),
                VersionReq::parse(">=1.0.0").unwrap(),
            )],
            vec![],
        )
        .unwrap();
    assert_eq!(planned[0].version, Version::new(1, 0, 0));
}
