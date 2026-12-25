// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use chrono::{Duration, Utc};
use ed25519_dalek::{Signer, SigningKey};
use semver::{Version, VersionReq};
use serde_json::{json, Value};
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
use depot_engine::trust::{compute_sha256, validate_repo_url, verify_sha256, VerifiedRepository};
use depot_engine::tx::{JournalAction, PackageFileEntry, PackagePayload, TransactionManager};

/// Build a standard TUF v1.0 Ed25519 key object and compute its canonical keyid.
fn tuf_ed25519_key(sk: &SigningKey) -> (String, Value) {
    let pub_hex = hex::encode(sk.verifying_key().to_bytes());
    let key_obj = json!({
        "keytype": "ed25519",
        "scheme": "ed25519",
        "keyval": { "public": pub_hex }
    });
    let canonical = cjson_bytes(&key_obj);
    (compute_sha256(&canonical), key_obj)
}

fn cjson_bytes(val: &Value) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut ser =
        serde_json::Serializer::with_formatter(&mut buf, olpc_cjson::CanonicalFormatter::new());
    serde::Serialize::serialize(val, &mut ser).unwrap();
    buf
}

struct TestKeys {
    root: SigningKey,
    targets: SigningKey,
    snapshot: SigningKey,
    timestamp: SigningKey,
}

impl TestKeys {
    fn from_seed(seed: u8) -> Self {
        Self {
            root: SigningKey::from_bytes(&[seed; 32]),
            targets: SigningKey::from_bytes(&[seed.wrapping_add(1); 32]),
            snapshot: SigningKey::from_bytes(&[seed.wrapping_add(2); 32]),
            timestamp: SigningKey::from_bytes(&[seed.wrapping_add(3); 32]),
        }
    }
}

fn sign_tuf(signed: &Value, signers: &[&SigningKey]) -> Vec<u8> {
    let canonical = cjson_bytes(signed);
    let sigs: Vec<Value> = signers
        .iter()
        .map(|sk| {
            let (keyid, _) = tuf_ed25519_key(sk);
            let sig = sk.sign(&canonical);
            json!({
                "keyid": keyid,
                "sig": hex::encode(sig.to_bytes())
            })
        })
        .collect();
    let envelope = json!({
        "signatures": sigs,
        "signed": signed
    });
    serde_json::to_vec_pretty(&envelope).unwrap()
}

fn write_tuf_repo(
    dir: &Path,
    keys: &TestKeys,
    root_version: u64,
    targets_version: u64,
    timestamp_expires_days: i64,
    target_bytes: &[u8],
) -> Vec<u8> {
    let meta = dir.join("metadata");
    let targets_dir = dir.join("targets");
    fs::create_dir_all(&meta).unwrap();
    fs::create_dir_all(targets_dir.join("packages")).unwrap();

    let (root_id, root_key) = tuf_ed25519_key(&keys.root);
    let (targets_id, targets_key) = tuf_ed25519_key(&keys.targets);
    let (snap_id, snap_key) = tuf_ed25519_key(&keys.snapshot);
    let (ts_id, ts_key) = tuf_ed25519_key(&keys.timestamp);

    let future =
        (Utc::now() + Duration::days(30)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let ts_expires = (Utc::now() + Duration::days(timestamp_expires_days))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    let root_signed = json!({
        "_type": "root",
        "spec_version": "1.0.0",
        "version": root_version,
        "consistent_snapshot": false,
        "expires": future,
        "keys": {
            &root_id: root_key,
            &targets_id: targets_key,
            &snap_id: snap_key,
            &ts_id: ts_key
        },
        "roles": {
            "root": { "keyids": [&root_id], "threshold": 1 },
            "targets": { "keyids": [&targets_id], "threshold": 1 },
            "snapshot": { "keyids": [&snap_id], "threshold": 1 },
            "timestamp": { "keyids": [&ts_id], "threshold": 1 }
        }
    });
    let root_bytes = sign_tuf(&root_signed, &[&keys.root]);
    fs::write(meta.join(format!("{root_version}.root.json")), &root_bytes).unwrap();

    let target_rel = "packages/org.example.app-1.0.0.dpk";
    fs::write(targets_dir.join(target_rel), target_bytes).unwrap();
    let target_sha = compute_sha256(target_bytes);

    let targets_signed = json!({
        "_type": "targets",
        "spec_version": "1.0.0",
        "version": targets_version,
        "expires": future,
        "targets": {
            target_rel: {
                "length": target_bytes.len(),
                "hashes": { "sha256": target_sha }
            }
        }
    });
    let targets_meta_bytes = sign_tuf(&targets_signed, &[&keys.targets]);
    fs::write(meta.join("targets.json"), &targets_meta_bytes).unwrap();

    let snap_signed = json!({
        "_type": "snapshot",
        "spec_version": "1.0.0",
        "version": targets_version,
        "expires": future,
        "meta": {
            "targets.json": {
                "version": targets_version
            }
        }
    });
    let snap_bytes = sign_tuf(&snap_signed, &[&keys.snapshot]);
    fs::write(meta.join("snapshot.json"), &snap_bytes).unwrap();

    let ts_signed = json!({
        "_type": "timestamp",
        "spec_version": "1.0.0",
        "version": targets_version,
        "expires": ts_expires,
        "meta": {
            "snapshot.json": {
                "version": targets_version,
                "length": snap_bytes.len(),
                "hashes": { "sha256": compute_sha256(&snap_bytes) }
            }
        }
    });
    let ts_bytes = sign_tuf(&ts_signed, &[&keys.timestamp]);
    fs::write(meta.join("timestamp.json"), &ts_bytes).unwrap();

    root_bytes
}

#[test]
fn tough_verifies_valid_repo_and_downloads_target() {
    let repo_dir = TempDir::new().unwrap();
    let store_dir = TempDir::new().unwrap();
    let keys = TestKeys::from_seed(1);

    let payload = b"verified tough dpk payload bytes".to_vec();
    let root_bytes = write_tuf_repo(repo_dir.path(), &keys, 1, 1, 7, &payload);

    let meta_url = Url::from_directory_path(repo_dir.path().join("metadata")).unwrap();
    let targets_url = Url::from_directory_path(repo_dir.path().join("targets")).unwrap();

    let repo = VerifiedRepository::load_blocking(
        "official",
        meta_url,
        targets_url,
        &root_bytes,
        store_dir.path(),
    )
    .unwrap();
    assert_eq!(repo.root_version(), 1);
    assert_eq!(repo.targets_version(), 1);
    assert_eq!(repo.snapshot_version(), 1);
    assert_eq!(repo.timestamp_version(), 1);

    let list = repo.targets();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name, "packages/org.example.app-1.0.0.dpk");

    let downloaded = repo
        .read_target_bytes_blocking("packages/org.example.app-1.0.0.dpk", 1024)
        .unwrap();
    assert_eq!(downloaded, payload);
    assert!(verify_sha256("app", &downloaded, &compute_sha256(&payload)).is_ok());
}

#[test]
fn tough_supports_root_key_rotation() {
    let repo_dir = TempDir::new().unwrap();
    let store_dir = TempDir::new().unwrap();
    let keys = TestKeys::from_seed(10);
    let new_root_sk = SigningKey::from_bytes(&[19u8; 32]);

    let root1_bytes = write_tuf_repo(repo_dir.path(), &keys, 1, 1, 7, b"pkg-v1");

    let (new_root_id, new_root_key) = tuf_ed25519_key(&new_root_sk);
    let (targets_id, targets_key) = tuf_ed25519_key(&keys.targets);
    let (snap_id, snap_key) = tuf_ed25519_key(&keys.snapshot);
    let (ts_id, ts_key) = tuf_ed25519_key(&keys.timestamp);
    let future =
        (Utc::now() + Duration::days(30)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let root2_signed = json!({
        "_type": "root",
        "spec_version": "1.0.0",
        "version": 2,
        "consistent_snapshot": false,
        "expires": future,
        "keys": {
            &new_root_id: new_root_key,
            &targets_id: targets_key,
            &snap_id: snap_key,
            &ts_id: ts_key
        },
        "roles": {
            "root": { "keyids": [&new_root_id], "threshold": 1 },
            "targets": { "keyids": [&targets_id], "threshold": 1 },
            "snapshot": { "keyids": [&snap_id], "threshold": 1 },
            "timestamp": { "keyids": [&ts_id], "threshold": 1 }
        }
    });
    let root2_bytes = sign_tuf(&root2_signed, &[&keys.root, &new_root_sk]);
    fs::write(repo_dir.path().join("metadata/2.root.json"), root2_bytes).unwrap();

    let meta_url = Url::from_directory_path(repo_dir.path().join("metadata")).unwrap();
    let targets_url = Url::from_directory_path(repo_dir.path().join("targets")).unwrap();
    let repo = VerifiedRepository::load_blocking(
        "official",
        meta_url,
        targets_url,
        &root1_bytes,
        store_dir.path(),
    )
    .unwrap();
    assert_eq!(repo.root_version(), 2);
}

#[test]
fn tough_rejects_http_downgrade_and_corrupt_target() {
    let http_url = Url::parse("http://insecure.example.org/repo").unwrap();
    assert!(matches!(
        validate_repo_url("official", &http_url),
        Err(EngineError::InvalidRepoConfig(_))
    ));

    let keys = TestKeys::from_seed(21);
    let repo_dir = TempDir::new().unwrap();
    let store_dir = TempDir::new().unwrap();
    let root_bytes = write_tuf_repo(repo_dir.path(), &keys, 1, 1, 7, b"good-bytes");
    fs::write(
        repo_dir
            .path()
            .join("targets/packages/org.example.app-1.0.0.dpk"),
        b"evil-bytes",
    )
    .unwrap();
    let repo = VerifiedRepository::load_blocking(
        "official",
        Url::from_directory_path(repo_dir.path().join("metadata")).unwrap(),
        Url::from_directory_path(repo_dir.path().join("targets")).unwrap(),
        &root_bytes,
        store_dir.path(),
    )
    .unwrap();
    let err = repo
        .read_target_bytes_blocking("packages/org.example.app-1.0.0.dpk", 1024)
        .unwrap_err();
    assert!(
        matches!(err, EngineError::DigestMismatch { .. }),
        "got {err}"
    );
}

#[test]
fn tough_rejects_expired_invalid_sig_and_rollback() {
    let keys = TestKeys::from_seed(31);
    let rogue_sk = SigningKey::from_bytes(&[99u8; 32]);

    // Expired timestamp.json
    let exp_dir = TempDir::new().unwrap();
    let exp_store = TempDir::new().unwrap();
    let exp_root = write_tuf_repo(exp_dir.path(), &keys, 1, 1, -2, b"good-bytes");
    let err = VerifiedRepository::load_blocking(
        "official",
        Url::from_directory_path(exp_dir.path().join("metadata")).unwrap(),
        Url::from_directory_path(exp_dir.path().join("targets")).unwrap(),
        &exp_root,
        exp_store.path(),
    )
    .unwrap_err();
    assert!(
        matches!(err, EngineError::MetadataExpired { .. }),
        "got {err}"
    );

    // Invalid signature on targets.json
    let bad_dir = TempDir::new().unwrap();
    let bad_store = TempDir::new().unwrap();
    let bad_root = write_tuf_repo(bad_dir.path(), &keys, 1, 1, 7, b"good-bytes");
    let future =
        (Utc::now() + Duration::days(30)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let rogue_targets = sign_tuf(
        &json!({
            "_type": "targets",
            "spec_version": "1.0.0",
            "version": 1,
            "expires": future,
            "targets": {}
        }),
        &[&rogue_sk],
    );
    fs::write(bad_dir.path().join("metadata/targets.json"), rogue_targets).unwrap();
    let err = VerifiedRepository::load_blocking(
        "official",
        Url::from_directory_path(bad_dir.path().join("metadata")).unwrap(),
        Url::from_directory_path(bad_dir.path().join("targets")).unwrap(),
        &bad_root,
        bad_store.path(),
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            EngineError::InvalidSignature(_) | EngineError::MetadataVerification(_)
        ),
        "got {err}"
    );

    // Rollback (datastore trusts v2, repo serves v1)
    let rb_dir = TempDir::new().unwrap();
    let rb_store = TempDir::new().unwrap();
    let rb_root = write_tuf_repo(rb_dir.path(), &keys, 1, 2, 7, b"good-bytes");
    let rb_meta_url = Url::from_directory_path(rb_dir.path().join("metadata")).unwrap();
    let rb_targets_url = Url::from_directory_path(rb_dir.path().join("targets")).unwrap();
    VerifiedRepository::load_blocking(
        "official",
        rb_meta_url.clone(),
        rb_targets_url.clone(),
        &rb_root,
        rb_store.path(),
    )
    .unwrap();
    write_tuf_repo(rb_dir.path(), &keys, 1, 1, 7, b"good-bytes");
    let err = VerifiedRepository::load_blocking(
        "official",
        rb_meta_url,
        rb_targets_url,
        &rb_root,
        rb_store.path(),
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            EngineError::MetadataRollback { .. } | EngineError::MetadataVerification(_)
        ),
        "got {err}"
    );
}

#[test]
fn canonical_abi_mapping_roundtrips() {
    assert_eq!(Arch::parse("arm64-v8a").unwrap(), Arch::Arm64);
    assert_eq!(Arch::parse("aarch64-linux-android").unwrap(), Arch::Arm64);
    assert_eq!(Arch::Arm64.dpk_arch(), "arm64");
    assert_eq!(Arch::Arm64.android_abi(), "arm64-v8a");
    assert_eq!(Arch::Arm64.rust_android_target(), "aarch64-linux-android");

    assert_eq!(Arch::parse("x86_64").unwrap(), Arch::X86_64);
    assert_eq!(Arch::parse("x86_64-linux-android").unwrap(), Arch::X86_64);
    assert_eq!(Arch::X86_64.dpk_arch(), "x86_64");
    assert_eq!(Arch::X86_64.android_abi(), "x86_64");
    assert_eq!(Arch::X86_64.rust_android_target(), "x86_64-linux-android");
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
            provides: vec![],
            replaces: vec![],
            dependencies: vec![
                DependencySpec {
                    package_id: "org.example.virtual-tls".into(),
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
            id: "org.example.rustls".into(),
            version: Version::new(1, 2, 0),
            repo_id: "official".into(),
            repo_priority: 100,
            architectures: vec![Arch::Arm64],
            abi_requires: vec![],
            provides: vec!["org.example.virtual-tls".into()],
            replaces: vec!["org.example.legacy-tls".into()],
            dependencies: vec![],
            conflicts: vec![],
        },
        PackageCandidate {
            id: "org.example.rustls".into(),
            version: Version::new(2, 0, 0),
            repo_id: "official".into(),
            repo_priority: 100,
            architectures: vec![Arch::Arm64],
            abi_requires: vec![],
            provides: vec!["org.example.virtual-tls".into()],
            replaces: vec![],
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
            provides: vec![],
            replaces: vec![],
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
            provides: vec![],
            replaces: vec![],
            dependencies: vec![],
            conflicts: vec![ConflictSpec {
                package_id: "org.example.virtual-tls".into(),
                version_req: VersionReq::parse(">=1.0.0").unwrap(),
            }],
        },
    ]
}

#[test]
fn pubgrub_handles_virtual_provides_conflicts_replaces_holds_and_optional() {
    let libdepot_abi = AbiProvider {
        name: "libdepot".into(),
        version: Version::new(0, 1, 0),
        arch: Arch::Arm64,
    };
    let candidates = sample_candidates();

    // Resolves virtual dep `org.example.virtual-tls` -> `org.example.rustls` 1.2.0
    let opts = ResolveOptions {
        host_arch: Some(Arch::Arm64),
        available_abis: vec![libdepot_abi.clone()],
        enabled_optional: BTreeMap::new(),
        held_packages: BTreeMap::new(),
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
    assert_eq!(ids, vec!["org.example.app", "org.example.rustls"]);
    assert_eq!(solved[1].replaces, vec!["org.example.legacy-tls"]);

    // Hold pins `org.example.rustls` to 2.0.0 -> app requiring ^1.0.0 fails resolution
    let mut held_packages = BTreeMap::new();
    held_packages.insert("org.example.rustls".into(), Version::new(2, 0, 0));
    let held_opts = ResolveOptions {
        held_packages,
        ..opts.clone()
    };
    let err = resolve(
        &candidates,
        &[(
            "org.example.app".into(),
            VersionReq::parse("^1.0.0").unwrap(),
        )],
        &held_opts,
    )
    .unwrap_err();
    assert!(matches!(err, EngineError::ResolutionFailed(_)), "got {err}");

    // Optional dep enabled
    let mut enabled_optional = BTreeMap::new();
    let mut set = BTreeSet::new();
    set.insert("org.example.plugin".into());
    enabled_optional.insert("org.example.app".into(), set);
    let opt_solved = resolve(
        &candidates,
        &[(
            "org.example.app".into(),
            VersionReq::parse("^1.0.0").unwrap(),
        )],
        &ResolveOptions {
            enabled_optional,
            ..opts.clone()
        },
    )
    .unwrap();
    assert_eq!(opt_solved.len(), 3);

    // Conflict against virtual `provides` name detected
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
fn holds_config_precedence_and_integrity_check() {
    let dir = TempDir::new().unwrap();
    let mut handle = EngineHandle::open(dir.path(), Arch::Arm64).unwrap();
    handle.integrity_check().unwrap();

    let v1 = PackagePayload {
        id: "org.example.svc".into(),
        name: "Service".into(),
        version: "1.0.0".into(),
        primary_category: "system".into(),
        tags: vec!["daemon".into()],
        repo_id: "official".into(),
        abi_name: None,
        abi_version: None,
        files: vec![
            PackageFileEntry {
                rel_path: "bin/svc".into(),
                contents: b"bin-v1".to_vec(),
                is_config: false,
                config_policy: None,
            },
            PackageFileEntry {
                rel_path: "etc/svc.conf".into(),
                contents: b"default=1".to_vec(),
                is_config: true,
                // Undefined package default -> must default to Preserve
                config_policy: None,
            },
        ],
    };
    handle.install(&v1).unwrap();
    fs::write(dir.path().join("etc/svc.conf"), b"user=custom").unwrap();

    // Hold blocks upgrade and remove
    handle.hold("org.example.svc", Some("pinned")).unwrap();
    let v2 = PackagePayload {
        version: "2.0.0".into(),
        files: vec![
            PackageFileEntry {
                rel_path: "bin/svc".into(),
                contents: b"bin-v2".to_vec(),
                is_config: false,
                config_policy: None,
            },
            PackageFileEntry {
                rel_path: "etc/svc.conf".into(),
                contents: b"default=2".to_vec(),
                is_config: true,
                // Even if package requests Replace, user preference below overrides it.
                config_policy: Some(ConfigPolicy::Replace),
            },
        ],
        ..v1.clone()
    };
    assert!(matches!(
        handle.upgrade(&v2, None),
        Err(EngineError::PackageHeld { .. })
    ));
    assert!(matches!(
        handle.remove("org.example.svc", None),
        Err(EngineError::PackageHeld { .. })
    ));
    assert!(handle.list_installed().unwrap()[0].held);

    // Unhold and set explicit user config pref = Preserve -> overrides package default Replace
    handle.unhold("org.example.svc").unwrap();
    handle
        .set_config_pref("org.example.svc", "etc/svc.conf", ConfigPolicy::Preserve)
        .unwrap();
    let up = handle.upgrade(&v2, None).unwrap();
    assert_eq!(up.preserved_configs, vec!["etc/svc.conf"]);
    assert_eq!(
        fs::read(dir.path().join("etc/svc.conf")).unwrap(),
        b"user=custom"
    );
    assert_eq!(
        fs::read(dir.path().join("etc/svc.conf.dpknew")).unwrap(),
        b"default=2"
    );

    // Remove with explicit call override Remove deletes config
    let rm = handle
        .remove("org.example.svc", Some(ConfigPolicy::Remove))
        .unwrap();
    assert_eq!(rm.preserved_configs, Vec::<String>::new());
    assert!(!dir.path().join("etc/svc.conf").exists());
    handle.integrity_check().unwrap();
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
            config_policy: None,
        }],
    };
    tx.install(&pkg_a).unwrap();

    let pkg_b = PackagePayload {
        id: "org.example.b".into(),
        ..pkg_a
    };
    let err = tx.install(&pkg_b).unwrap_err();
    assert!(
        matches!(err, EngineError::OwnershipConflict { .. }),
        "got {err}"
    );
    assert_eq!(fs::read(dir.path().join("bin/shared")).unwrap(), b"from-a");
}

#[test]
fn interrupted_transaction_recovery_rolls_back_files() {
    let dir = TempDir::new().unwrap();
    let tx = TransactionManager::open(dir.path()).unwrap();

    fs::create_dir_all(dir.path().join("bin")).unwrap();
    fs::write(dir.path().join("bin/app"), b"old-good").unwrap();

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
