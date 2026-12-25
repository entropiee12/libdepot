// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use chrono::{Duration, Utc};
use ed25519_dalek::{Signer, SigningKey};
use semver::{Version, VersionReq};
use tempfile::TempDir;
use url::Url;

use depot_engine::abi::{check_abi_compatible, AbiProvider, AbiRequirement, Arch};
use depot_engine::db::{ConfigPolicy, TransactionKind, TransactionRecord, TransactionState};
use depot_engine::error::EngineError;
use depot_engine::ffi::EngineHandle;
use depot_engine::repo::{select_preferred_index, RepoCandidate, RepoConfig, RepoSet};
use depot_engine::resolver::{
    resolve, ConflictSpec, DependencySpec, PackageCandidate, ResolveOptions,
};
use depot_engine::trust::{
    canonical_json, compute_sha256, ed25519_key_id, fetch_verified_target, verify_root,
    verify_sha256, verify_targets, ArtifactFetcher, MetadataSignature, RolePolicy, RootMetadata,
    SignedMetadata, TargetInfo, TargetsMetadata, TrustedKey,
};
use depot_engine::tx::{JournalAction, PackageFileEntry, PackagePayload, TransactionManager};

struct MapFetcher {
    files: BTreeMap<String, Vec<u8>>,
}

impl ArtifactFetcher for MapFetcher {
    fn fetch(&self, target_path: &str, max_bytes: u64) -> depot_engine::Result<Vec<u8>> {
        let data = self
            .files
            .get(target_path)
            .ok_or_else(|| EngineError::FetchFailed {
                target: target_path.to_string(),
                reason: "not found".into(),
            })?;
        let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
        if size > max_bytes {
            return Err(EngineError::ArtifactTooLarge {
                target: target_path.to_string(),
                size,
                limit: max_bytes,
            });
        }
        Ok(data.clone())
    }
}

fn sign_envelope<T: serde::Serialize>(payload: T, signers: &[&SigningKey]) -> SignedMetadata<T> {
    let bytes = canonical_json(&payload).unwrap();
    let signatures = signers
        .iter()
        .map(|sk| {
            let pk = sk.verifying_key().to_bytes();
            let keyid = ed25519_key_id(&pk);
            let sig = sk.sign(&bytes);
            MetadataSignature {
                keyid,
                sig: hex::encode(sig.to_bytes()),
            }
        })
        .collect();
    SignedMetadata {
        signatures,
        signed: payload,
    }
}

fn make_key_entry(sk: &SigningKey) -> (String, TrustedKey) {
    let pk = sk.verifying_key().to_bytes();
    (
        ed25519_key_id(&pk),
        TrustedKey {
            keytype: "ed25519".into(),
            keyval: hex::encode(pk),
        },
    )
}

fn make_root(
    root_sk: &SigningKey,
    targets_sk: &SigningKey,
    version: u64,
    expires_in_days: i64,
) -> RootMetadata {
    let (root_id, root_key) = make_key_entry(root_sk);
    let (targets_id, targets_key) = make_key_entry(targets_sk);
    let mut keys = BTreeMap::new();
    keys.insert(root_id.clone(), root_key);
    keys.insert(targets_id.clone(), targets_key);

    let mut roles = BTreeMap::new();
    roles.insert(
        "root".into(),
        RolePolicy {
            keyids: vec![root_id],
            threshold: 1,
        },
    );
    roles.insert(
        "targets".into(),
        RolePolicy {
            keyids: vec![targets_id],
            threshold: 1,
        },
    );

    RootMetadata {
        version,
        expires: Utc::now() + Duration::days(expires_in_days),
        keys,
        roles,
    }
}

#[test]
fn corrupted_download_sha256_mismatch_rejected() {
    let good = b"legit package bytes".to_vec();
    let bad = b"corrupt pkg!! bytes".to_vec();
    let sha = compute_sha256(&good);

    let mut hashes = BTreeMap::new();
    hashes.insert("sha256".into(), sha);
    let mut targets_map = BTreeMap::new();
    targets_map.insert(
        "packages/org.example.app-1.0.0.dpk".into(),
        TargetInfo {
            length: good.len() as u64,
            hashes,
        },
    );
    let targets = TargetsMetadata {
        version: 1,
        expires: Utc::now() + Duration::days(7),
        targets: targets_map,
    };

    let mut files = BTreeMap::new();
    files.insert("packages/org.example.app-1.0.0.dpk".into(), bad);
    let fetcher = MapFetcher { files };

    let err = fetch_verified_target(
        &targets,
        &fetcher,
        "packages/org.example.app-1.0.0.dpk",
        1024,
    )
    .unwrap_err();
    assert!(
        matches!(err, EngineError::DigestMismatch { .. }),
        "got {err}"
    );

    // Direct helper check
    assert!(verify_sha256("a.dpk", &good, &compute_sha256(&good)).is_ok());
}

#[test]
fn valid_download_passes_verification() {
    let good = b"verified dpk payload".to_vec();
    let mut hashes = BTreeMap::new();
    hashes.insert("sha256".into(), compute_sha256(&good));
    let mut targets_map = BTreeMap::new();
    targets_map.insert(
        "packages/ok.dpk".into(),
        TargetInfo {
            length: good.len() as u64,
            hashes,
        },
    );
    let targets = TargetsMetadata {
        version: 1,
        expires: Utc::now() + Duration::days(7),
        targets: targets_map,
    };
    let mut files = BTreeMap::new();
    files.insert("packages/ok.dpk".into(), good.clone());
    let fetched =
        fetch_verified_target(&targets, &MapFetcher { files }, "packages/ok.dpk", 1024).unwrap();
    assert_eq!(fetched, good);
}

#[test]
fn invalid_tampered_expired_and_rollback_signatures_rejected() {
    let root_sk = SigningKey::from_bytes(&[1u8; 32]);
    let targets_sk = SigningKey::from_bytes(&[2u8; 32]);
    let rogue_sk = SigningKey::from_bytes(&[9u8; 32]);

    let trusted_root = make_root(&root_sk, &targets_sk, 2, 30);
    let now = Utc::now();

    // Valid root update (version 3)
    let root_v3 = make_root(&root_sk, &targets_sk, 3, 30);
    let signed_v3 = sign_envelope(root_v3.clone(), &[&root_sk]);
    assert!(verify_root(&trusted_root, &signed_v3, now).is_ok());

    // Tampered root payload
    let mut tampered = signed_v3.clone();
    tampered.signed.version = 4;
    let err = verify_root(&trusted_root, &tampered, now).unwrap_err();
    assert!(matches!(err, EngineError::InvalidSignature(_)), "got {err}");

    // Untrusted key signing root
    let untrusted = sign_envelope(root_v3.clone(), &[&rogue_sk]);
    let err = verify_root(&trusted_root, &untrusted, now).unwrap_err();
    assert!(matches!(err, EngineError::InvalidSignature(_)), "got {err}");

    // Rollback (version 1 < trusted 2)
    let rollback_root = sign_envelope(make_root(&root_sk, &targets_sk, 1, 30), &[&root_sk]);
    let err = verify_root(&trusted_root, &rollback_root, now).unwrap_err();
    assert!(
        matches!(err, EngineError::MetadataRollback { .. }),
        "got {err}"
    );

    // Expired root
    let expired_root = sign_envelope(make_root(&root_sk, &targets_sk, 3, -1), &[&root_sk]);
    let err = verify_root(&trusted_root, &expired_root, now).unwrap_err();
    assert!(
        matches!(err, EngineError::MetadataExpired { .. }),
        "got {err}"
    );

    // Targets verification: valid, wrong key, expired, rollback
    let valid_targets = TargetsMetadata {
        version: 5,
        expires: now + Duration::days(7),
        targets: BTreeMap::new(),
    };
    let signed_targets = sign_envelope(valid_targets.clone(), &[&targets_sk]);
    assert!(verify_targets(&trusted_root, Some(4), &signed_targets, now).is_ok());

    let err = verify_targets(&trusted_root, Some(6), &signed_targets, now).unwrap_err();
    assert!(
        matches!(err, EngineError::MetadataRollback { .. }),
        "got {err}"
    );

    let rogue_targets = sign_envelope(valid_targets, &[&rogue_sk]);
    let err = verify_targets(&trusted_root, None, &rogue_targets, now).unwrap_err();
    assert!(matches!(err, EngineError::InvalidSignature(_)), "got {err}");

    let expired_targets = sign_envelope(
        TargetsMetadata {
            version: 6,
            expires: now - Duration::seconds(1),
            targets: BTreeMap::new(),
        },
        &[&targets_sk],
    );
    let err = verify_targets(&trusted_root, Some(5), &expired_targets, now).unwrap_err();
    assert!(
        matches!(err, EngineError::MetadataExpired { .. }),
        "got {err}"
    );
}

#[test]
fn repository_priority_selection() {
    let repos = RepoSet::new(vec![
        RepoConfig {
            id: "community".into(),
            url: Url::parse("https://community.example.org/repo").unwrap(),
            priority: 10,
            enabled: true,
            trusted_root_keys: vec![],
        },
        RepoConfig {
            id: "official".into(),
            url: Url::parse("https://official.example.org/repo").unwrap(),
            priority: 100,
            enabled: true,
            trusted_root_keys: vec![],
        },
        RepoConfig {
            id: "disabled".into(),
            url: Url::parse("https://disabled.example.org/repo").unwrap(),
            priority: 999,
            enabled: false,
            trusted_root_keys: vec![],
        },
    ])
    .unwrap();

    let ordered: Vec<&str> = repos
        .enabled_by_priority()
        .into_iter()
        .map(|r| r.id.as_str())
        .collect();
    assert_eq!(ordered, vec!["official", "community"]);

    let v1 = Version::new(1, 0, 0);
    let v2 = Version::new(2, 0, 0);
    let candidates = vec![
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
    // Official priority 100 beats community priority 10 even with older version.
    assert_eq!(select_preferred_index(&candidates), Some(1));
}

fn sample_candidates() -> Vec<PackageCandidate> {
    vec![
        PackageCandidate {
            id: "org.example.app".into(),
            version: Version::new(1, 0, 0),
            repo_id: "official".into(),
            repo_priority: 100,
            architectures: vec![Arch::Arm64, Arch::X86_64],
            abi_requires: vec![AbiRequirement {
                name: "libdepot".into(),
                version_req: VersionReq::parse("^0.1.0").unwrap(),
                arch: Some(Arch::Arm64),
            }],
            dependencies: vec![
                DependencySpec {
                    package_id: "org.example.lib".into(),
                    version_req: VersionReq::parse("^1.0.0").unwrap(),
                    optional: false,
                },
                DependencySpec {
                    package_id: "org.example.plugin".into(),
                    version_req: VersionReq::parse("^1.0.0").unwrap(),
                    optional: true,
                },
            ],
            conflicts: vec![],
        },
        PackageCandidate {
            id: "org.example.lib".into(),
            version: Version::new(1, 2, 0),
            repo_id: "official".into(),
            repo_priority: 100,
            architectures: vec![Arch::Arm64],
            abi_requires: vec![],
            dependencies: vec![],
            conflicts: vec![],
        },
        PackageCandidate {
            id: "org.example.plugin".into(),
            version: Version::new(1, 0, 0),
            repo_id: "community".into(),
            repo_priority: 10,
            architectures: vec![Arch::Arm64],
            abi_requires: vec![],
            dependencies: vec![],
            conflicts: vec![],
        },
        PackageCandidate {
            id: "org.example.conflict".into(),
            version: Version::new(1, 0, 0),
            repo_id: "official".into(),
            repo_priority: 100,
            architectures: vec![Arch::Arm64],
            abi_requires: vec![],
            dependencies: vec![],
            conflicts: vec![ConflictSpec {
                package_id: "org.example.lib".into(),
                version_req: VersionReq::parse(">=1.0.0").unwrap(),
            }],
        },
    ]
}

#[test]
fn pubgrub_resolution_handles_deps_optional_conflicts_and_abi() {
    let libdepot_abi = AbiProvider {
        name: "libdepot".into(),
        version: Version::new(0, 1, 0),
        arch: Arch::Arm64,
    };
    let candidates = sample_candidates();

    // Optional dep disabled by default
    let opts = ResolveOptions {
        host_arch: Arch::Arm64,
        available_abis: vec![libdepot_abi.clone()],
        enabled_optional: BTreeMap::new(),
    };
    let solved = resolve(
        &candidates,
        &[(
            "org.example.app".into(),
            VersionReq::parse("^1.0.0").unwrap(),
        )],
        &opts,
    )
    .unwrap();
    let ids: Vec<&str> = solved.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(ids, vec!["org.example.app", "org.example.lib"]);

    // Optional dep enabled
    let mut enabled_optional = BTreeMap::new();
    let mut set = BTreeSet::new();
    set.insert("org.example.plugin".into());
    enabled_optional.insert("org.example.app".into(), set);
    let opts_with_opt = ResolveOptions {
        host_arch: Arch::Arm64,
        available_abis: vec![libdepot_abi.clone()],
        enabled_optional,
    };
    let solved = resolve(
        &candidates,
        &[(
            "org.example.app".into(),
            VersionReq::parse("^1.0.0").unwrap(),
        )],
        &opts_with_opt,
    )
    .unwrap();
    let ids: Vec<&str> = solved.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(
        ids,
        vec!["org.example.app", "org.example.lib", "org.example.plugin"]
    );

    // Conflict detected
    let err = resolve(
        &candidates,
        &[
            (
                "org.example.app".into(),
                VersionReq::parse("^1.0.0").unwrap(),
            ),
            (
                "org.example.conflict".into(),
                VersionReq::parse("^1.0.0").unwrap(),
            ),
        ],
        &opts,
    )
    .unwrap_err();
    assert!(matches!(err, EngineError::ResolutionFailed(_)), "got {err}");

    // Incompatible ABI rejected
    let bad_abi_opts = ResolveOptions {
        host_arch: Arch::Arm64,
        available_abis: vec![AbiProvider {
            name: "libdepot".into(),
            version: Version::new(0, 2, 0),
            arch: Arch::Arm64,
        }],
        enabled_optional: BTreeMap::new(),
    };
    let err = resolve(
        &candidates,
        &[(
            "org.example.app".into(),
            VersionReq::parse("^1.0.0").unwrap(),
        )],
        &bad_abi_opts,
    )
    .unwrap_err();
    assert!(matches!(err, EngineError::ResolutionFailed(_)), "got {err}");
}

#[test]
fn abi_checker_rejects_mismatched_arch_and_version() {
    let prov = AbiProvider {
        name: "libdepot".into(),
        version: Version::new(1, 2, 0),
        arch: Arch::Arm64,
    };
    assert!(check_abi_compatible(
        &prov,
        &AbiRequirement {
            name: "libdepot".into(),
            version_req: VersionReq::parse("^1.0.0").unwrap(),
            arch: Some(Arch::Arm64),
        }
    )
    .is_ok());

    assert!(check_abi_compatible(
        &prov,
        &AbiRequirement {
            name: "libdepot".into(),
            version_req: VersionReq::parse("^1.0.0").unwrap(),
            arch: Some(Arch::X86_64),
        }
    )
    .is_err());

    assert!(check_abi_compatible(
        &prov,
        &AbiRequirement {
            name: "libdepot".into(),
            version_req: VersionReq::parse("^2.0.0").unwrap(),
            arch: None,
        }
    )
    .is_err());
}

#[test]
fn exclusive_file_ownership_prevents_overwrite() {
    let dir = TempDir::new().unwrap();
    let mut tx = TransactionManager::open(dir.path()).unwrap();

    let pkg_a = PackagePayload {
        id: "org.example.a".into(),
        name: "A".into(),
        version: "1.0.0".into(),
        primary_category: "tools".into(),
        tags: vec!["cli".into()],
        repo_id: "official".into(),
        abi_name: None,
        abi_version: None,
        files: vec![PackageFileEntry {
            rel_path: "bin/shared".into(),
            contents: b"from-a".to_vec(),
            is_config: false,
            config_policy: ConfigPolicy::Preserve,
        }],
    };
    tx.install(&pkg_a).unwrap();

    let pkg_b = PackagePayload {
        id: "org.example.b".into(),
        name: "B".into(),
        version: "1.0.0".into(),
        primary_category: "tools".into(),
        tags: vec![],
        repo_id: "official".into(),
        abi_name: None,
        abi_version: None,
        files: vec![PackageFileEntry {
            rel_path: "bin/shared".into(),
            contents: b"from-b".to_vec(),
            is_config: false,
            config_policy: ConfigPolicy::Preserve,
        }],
    };
    let err = tx.install(&pkg_b).unwrap_err();
    assert!(
        matches!(err, EngineError::OwnershipConflict { .. }),
        "got {err}"
    );
    assert_eq!(fs::read(dir.path().join("bin/shared")).unwrap(), b"from-a");
}

#[test]
fn config_preservation_on_upgrade_and_remove() {
    let dir = TempDir::new().unwrap();
    let mut tx = TransactionManager::open(dir.path()).unwrap();

    let v1 = PackagePayload {
        id: "org.example.svc".into(),
        name: "Service".into(),
        version: "1.0.0".into(),
        primary_category: "system".into(),
        tags: vec!["daemon".into(), "network".into()],
        repo_id: "official".into(),
        abi_name: None,
        abi_version: None,
        files: vec![
            PackageFileEntry {
                rel_path: "bin/svc".into(),
                contents: b"bin-v1".to_vec(),
                is_config: false,
                config_policy: ConfigPolicy::Preserve,
            },
            PackageFileEntry {
                rel_path: "etc/svc.conf".into(),
                contents: b"default=1".to_vec(),
                is_config: true,
                config_policy: ConfigPolicy::Preserve,
            },
        ],
    };
    tx.install(&v1).unwrap();

    // User customizes config
    fs::write(dir.path().join("etc/svc.conf"), b"user=custom").unwrap();

    let v2 = PackagePayload {
        version: "2.0.0".into(),
        files: vec![
            PackageFileEntry {
                rel_path: "bin/svc".into(),
                contents: b"bin-v2".to_vec(),
                is_config: false,
                config_policy: ConfigPolicy::Preserve,
            },
            PackageFileEntry {
                rel_path: "etc/svc.conf".into(),
                contents: b"default=2".to_vec(),
                is_config: true,
                config_policy: ConfigPolicy::Preserve,
            },
        ],
        ..v1.clone()
    };
    let summary = tx.upgrade(&v2, None).unwrap();
    assert_eq!(summary.preserved_configs, vec!["etc/svc.conf"]);
    assert_eq!(fs::read(dir.path().join("bin/svc")).unwrap(), b"bin-v2");
    assert_eq!(
        fs::read(dir.path().join("etc/svc.conf")).unwrap(),
        b"user=custom"
    );
    assert_eq!(
        fs::read(dir.path().join("etc/svc.conf.dpknew")).unwrap(),
        b"default=2"
    );

    // Remove preserves config by default
    let rm_summary = tx.remove("org.example.svc", None).unwrap();
    assert_eq!(rm_summary.preserved_configs, vec!["etc/svc.conf"]);
    assert!(!dir.path().join("bin/svc").exists());
    assert!(dir.path().join("etc/svc.conf").exists());

    // Reinstall & remove with explicit ConfigPolicy::Remove deletes config
    tx.install(&v2).unwrap();
    let rm_purge = tx
        .remove("org.example.svc", Some(ConfigPolicy::Remove))
        .unwrap();
    assert_eq!(rm_purge.preserved_configs, Vec::<String>::new());
    assert!(!dir.path().join("etc/svc.conf").exists());
}

#[test]
fn interrupted_transaction_recovery_rolls_back_files() {
    let dir = TempDir::new().unwrap();
    let tx = TransactionManager::open(dir.path()).unwrap();

    // Existing file before interrupted upgrade
    fs::create_dir_all(dir.path().join("bin")).unwrap();
    fs::write(dir.path().join("bin/app"), b"old-good").unwrap();

    // Simulate a crash mid-transaction: backup exists, target was overwritten, new partial file created
    let tx_id = "upgrade-simulated-crash";
    let backup_dir = dir.path().join(".depot/backup").join(tx_id);
    let staging_dir = dir.path().join(".depot/staging").join(tx_id);
    fs::create_dir_all(backup_dir.join("bin")).unwrap();
    fs::create_dir_all(&staging_dir).unwrap();
    fs::write(backup_dir.join("bin/app"), b"old-good").unwrap();
    fs::write(dir.path().join("bin/app"), b"half-written").unwrap();
    fs::write(dir.path().join("bin/new-partial"), b"partial").unwrap();

    let actions = vec![
        JournalAction {
            rel_path: "bin/app".into(),
            had_backup: true,
        },
        JournalAction {
            rel_path: "bin/new-partial".into(),
            had_backup: false,
        },
    ];
    let now = Utc::now().to_rfc3339();
    tx.db()
        .insert_transaction(&TransactionRecord {
            id: tx_id.into(),
            kind: TransactionKind::Upgrade,
            package_id: "org.example.app".into(),
            from_version: Some("1.0.0".into()),
            to_version: Some("2.0.0".into()),
            state: TransactionState::Applying,
            staging_dir: staging_dir.to_string_lossy().into_owned(),
            backup_dir: backup_dir.to_string_lossy().into_owned(),
            journal_json: serde_json::to_string(&actions).unwrap(),
            started_at: now.clone(),
            updated_at: now,
        })
        .unwrap();

    let mut handle = EngineHandle::open(dir.path(), Arch::Arm64).unwrap();
    let recovered = handle.recover().unwrap();
    assert_eq!(recovered, vec![tx_id]);
    assert_eq!(fs::read(dir.path().join("bin/app")).unwrap(), b"old-good");
    assert!(!dir.path().join("bin/new-partial").exists());
    assert!(!backup_dir.exists());
    assert!(!staging_dir.exists());
    assert_eq!(
        tx.db().list_interrupted_transactions().unwrap(),
        Vec::<TransactionRecord>::new()
    );
}
