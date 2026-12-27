// SPDX-License-Identifier: GPL-3.0-or-later

//! Wave 5 native DPK lifecycle integration tests in disposable temp roots:
//! - Standalone `libdepot.dpk` -> `depot-cli.dpk` `PubGrub` dependency resolution
//! - Exclusive file ownership conflicts across native DPK packages
//! - Config preservation precedence matrix (`Preserve`/`Replace`/`Remove` +
//!   user override > package default > `Preserve`)
//! - F-Droid v2 + native Depot multi-repo priority coexistence

use std::collections::BTreeMap;
use std::fs;

use semver::{Version, VersionReq};
use tempfile::TempDir;
use url::Url;

use depot_engine::abi::{AbiProvider, AbiRequirement, Arch};
use depot_engine::db::ConfigPolicy;
use depot_engine::error::EngineError;
use depot_engine::fdroid::parse_fdroid_index_v2;
use depot_engine::ffi::EngineHandle;
use depot_engine::repo::{merge_indexes_by_priority, parse_repo_index};
use depot_engine::resolver::{resolve, DependencySpec, PackageCandidate, ResolveOptions};
use depot_engine::tx::{PackageFileEntry, PackagePayload};

#[test]
fn standalone_libdepot_dpk_satisfies_depot_cli_dpk_resolution() {
    let candidates = vec![
        PackageCandidate {
            id: "org.depot.libdepot".into(),
            version: Version::new(0, 1, 0),
            repo_id: "official".into(),
            repo_priority: 100,
            architectures: vec![Arch::Arm64, Arch::X86_64],
            abi_requires: vec![],
            provides: vec![],
            replaces: vec![],
            dependencies: vec![],
            conflicts: vec![],
        },
        PackageCandidate {
            id: "org.depot.cli".into(),
            version: Version::new(0, 1, 0),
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
            dependencies: vec![DependencySpec {
                package_id: "org.depot.libdepot".into(),
                version_req: VersionReq::parse("^0.1.0").unwrap(),
                optional: false,
            }],
            conflicts: vec![],
        },
    ];

    let solved = resolve(
        &candidates,
        &[("org.depot.cli".into(), VersionReq::parse("^0.1.0").unwrap())],
        &ResolveOptions {
            host_arch: Some(Arch::Arm64),
            available_abis: vec![AbiProvider {
                name: "libdepot".into(),
                version: Version::new(0, 1, 0),
                arch: Arch::Arm64,
            }],
            enabled_optional: BTreeMap::new(),
            held_packages: BTreeMap::new(),
        },
    )
    .unwrap();
    let ids: Vec<&str> = solved.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(ids, vec!["org.depot.cli", "org.depot.libdepot"]);

    // Incompatible libdepot ABI rejects depot-cli cleanly.
    let err = resolve(
        &candidates,
        &[("org.depot.cli".into(), VersionReq::parse("^0.1.0").unwrap())],
        &ResolveOptions {
            host_arch: Some(Arch::Arm64),
            available_abis: vec![AbiProvider {
                name: "libdepot".into(),
                version: Version::new(0, 2, 0),
                arch: Arch::Arm64,
            }],
            enabled_optional: BTreeMap::new(),
            held_packages: BTreeMap::new(),
        },
    )
    .unwrap_err();
    assert!(matches!(err, EngineError::ResolutionFailed(_)), "got {err}");
}

#[test]
fn native_dpk_exclusive_file_ownership_blocks_collisions() {
    let dir = TempDir::new().unwrap();
    let mut handle = EngineHandle::open(dir.path(), Arch::Arm64).unwrap();

    let libdepot = PackagePayload {
        id: "org.depot.libdepot".into(),
        name: "libdepot".into(),
        version: "0.1.0".into(),
        primary_category: "libraries".into(),
        tags: vec!["core".into()],
        repo_id: "official".into(),
        abi_name: Some("libdepot".into()),
        abi_version: Some("0.1.0".into()),
        files: vec![PackageFileEntry {
            rel_path: "lib/libdepot.so".into(),
            contents: b"official-libdepot".to_vec(),
            is_config: false,
            config_policy: None,
        }],
    };
    handle.install(&libdepot).unwrap();

    let intruder = PackagePayload {
        id: "org.thirdparty.fork".into(),
        name: "Fork".into(),
        version: "1.0.0".into(),
        primary_category: "libraries".into(),
        tags: vec![],
        repo_id: "community".into(),
        abi_name: None,
        abi_version: None,
        files: vec![PackageFileEntry {
            rel_path: "lib/libdepot.so".into(),
            contents: b"evil-override".to_vec(),
            is_config: false,
            config_policy: None,
        }],
    };
    let err = handle.install(&intruder).unwrap_err();
    assert!(
        matches!(err, EngineError::OwnershipConflict { .. }),
        "got {err}"
    );
    assert_eq!(
        fs::read(dir.path().join("lib/libdepot.so")).unwrap(),
        b"official-libdepot"
    );
}

#[test]
fn config_preservation_precedence_matrix() {
    let dir = TempDir::new().unwrap();
    let mut handle = EngineHandle::open(dir.path(), Arch::Arm64).unwrap();

    let make_pkg =
        |version: &str, cfg_bytes: &[u8], pkg_default: Option<ConfigPolicy>| PackagePayload {
            id: "org.depot.cli".into(),
            name: "Depot CLI".into(),
            version: version.into(),
            primary_category: "tools".into(),
            tags: vec!["cli".into()],
            repo_id: "official".into(),
            abi_name: None,
            abi_version: None,
            files: vec![PackageFileEntry {
                rel_path: "etc/depot.toml".into(),
                contents: cfg_bytes.to_vec(),
                is_config: true,
                config_policy: pkg_default,
            }],
        };

    // 1. Undefined package default -> preserves existing user-edited config and writes .dpknew.
    handle.install(&make_pkg("1.0.0", b"v1", None)).unwrap();
    fs::write(dir.path().join("etc/depot.toml"), b"user-v1").unwrap();
    handle
        .upgrade(&make_pkg("1.1.0", b"v1.1", None), None)
        .unwrap();
    assert_eq!(
        fs::read(dir.path().join("etc/depot.toml")).unwrap(),
        b"user-v1"
    );
    assert_eq!(
        fs::read(dir.path().join("etc/depot.toml.dpknew")).unwrap(),
        b"v1.1"
    );

    // 2. Package default Replace is overridden by explicit user pref Preserve.
    handle
        .set_config_pref("org.depot.cli", "etc/depot.toml", ConfigPolicy::Preserve)
        .unwrap();
    handle
        .upgrade(
            &make_pkg("1.2.0", b"v1.2", Some(ConfigPolicy::Replace)),
            None,
        )
        .unwrap();
    assert_eq!(
        fs::read(dir.path().join("etc/depot.toml")).unwrap(),
        b"user-v1"
    );

    // 3. Explicit call override Replace supersedes persisted pref & replaces file.
    handle
        .upgrade(
            &make_pkg("1.3.0", b"v1.3", Some(ConfigPolicy::Preserve)),
            Some(ConfigPolicy::Replace),
        )
        .unwrap();
    assert_eq!(
        fs::read(dir.path().join("etc/depot.toml")).unwrap(),
        b"v1.3"
    );

    // 4. Remove with call override Remove deletes config file.
    handle
        .remove("org.depot.cli", Some(ConfigPolicy::Remove))
        .unwrap();
    assert!(!dir.path().join("etc/depot.toml").exists());
}

#[test]
fn fdroid_v2_and_native_depot_multi_repo_priority_coexistence() {
    let sha = "c".repeat(64);
    let fdroid_json = format!(
        r#"{{
            "repo": {{ "address": "https://fdroid.example.org/repo" }},
            "packages": {{
                "org.example.shared": {{
                    "metadata": {{
                        "name": {{ "en-US": "Shared App (F-Droid)" }},
                        "categories": ["Utilities"]
                    }},
                    "versions": {{
                        "v9": {{
                            "manifest": {{ "versionName": "9.0.0", "versionCode": 90 }},
                            "file": {{ "name": "/shared-9.0.0.apk", "sha256": "{sha}", "size": 1024 }}
                        }}
                    }}
                }},
                "org.fdroid.only": {{
                    "metadata": {{
                        "name": {{ "en-US": "F-Droid Only" }},
                        "categories": ["Tools"]
                    }},
                    "versions": {{
                        "v1": {{
                            "manifest": {{ "versionName": "1.0.0", "versionCode": 1 }},
                            "file": {{ "name": "/only-1.0.0.apk", "sha256": "{sha}", "size": 512 }}
                        }}
                    }}
                }}
            }}
        }}"#
    );

    let fdroid_idx = parse_fdroid_index_v2(
        "fdroid-custom",
        &Url::parse("https://fdroid.example.org/repo").unwrap(),
        &fdroid_json,
    )
    .unwrap();
    let native_idx = parse_repo_index(
        r#"{
            "schema": 1,
            "repo_id": "depot-official",
            "packages": [
                {"id": "org.example.shared", "name": "Shared App (Depot)", "version": "2.0.0"},
                {"id": "org.depot.cli", "name": "Depot CLI", "version": "0.1.0"}
            ]
        }"#,
    )
    .unwrap();

    // Native Depot repo (priority 100) beats F-Droid (priority 50) for shared package,
    // while F-Droid-only packages coexist cleanly.
    let merged = merge_indexes_by_priority(&[(50, fdroid_idx), (100, native_idx)]);
    assert_eq!(merged.len(), 3);

    let shared = merged
        .iter()
        .find(|m| m.entry.id == "org.example.shared")
        .unwrap();
    assert_eq!(shared.repo_id, "depot-official");
    assert_eq!(shared.entry.version, Version::new(2, 0, 0));

    let fdroid_only = merged
        .iter()
        .find(|m| m.entry.id == "org.fdroid.only")
        .unwrap();
    assert_eq!(fdroid_only.repo_id, "fdroid-custom");
}
