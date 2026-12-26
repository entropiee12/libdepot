// SPDX-License-Identifier: GPL-3.0-or-later

//! Tests for multi-repo index merging and `EngineHandle::plan_upgrade_all`.

use semver::{Version, VersionReq};
use tempfile::TempDir;

use depot_engine::abi::{AbiProvider, AbiRequirement, Arch};
use depot_engine::error::EngineError;
use depot_engine::ffi::EngineHandle;
use depot_engine::repo::{merge_indexes_by_priority, parse_repo_index};
use depot_engine::resolver::PackageCandidate;
use depot_engine::tx::{PackageFileEntry, PackagePayload};

#[test]
fn parse_repo_index_validates_schema_and_ids() {
    let valid = r#"{
        "schema": 1,
        "repo_id": "official",
        "packages": [
            {
                "id": "org.example.app",
                "name": "Example App",
                "version": "1.2.3",
                "primary_category": "tools",
                "tags": ["cli"],
                "target_path": "packages/org.example.app-1.2.3.dpk",
                "architectures": ["arm64", "x86_64"]
            }
        ]
    }"#;
    let parsed = parse_repo_index(valid).unwrap();
    assert_eq!(parsed.repo_id, "official");
    assert_eq!(parsed.packages.len(), 1);
    assert_eq!(parsed.packages[0].version, Version::new(1, 2, 3));

    assert!(matches!(
        parse_repo_index(r#"{"schema": 2, "repo_id": "official", "packages": []}"#),
        Err(EngineError::InvalidRepoConfig(_))
    ));
    assert!(matches!(
        parse_repo_index(r#"{"schema": 1, "repo_id": "  ", "packages": []}"#),
        Err(EngineError::InvalidRepoConfig(_))
    ));
    assert!(matches!(
        parse_repo_index(
            r#"{"schema": 1, "repo_id": "official", "packages": [{"id": "", "version": "1.0.0"}]}"#
        ),
        Err(EngineError::InvalidRepoConfig(_))
    ));
}

#[test]
fn merge_indexes_by_priority_and_deterministic_tie_breaks() {
    let low_repo = parse_repo_index(
        r#"{
            "schema": 1,
            "repo_id": "community",
            "packages": [
                {"id": "org.example.prio", "version": "9.0.0"},
                {"id": "org.example.ver", "version": "2.0.0"},
                {"id": "org.example.only-low", "version": "1.0.0"}
            ]
        }"#,
    )
    .unwrap();
    let high_repo = parse_repo_index(
        r#"{
            "schema": 1,
            "repo_id": "official",
            "packages": [
                {"id": "org.example.prio", "version": "1.5.0"}
            ]
        }"#,
    )
    .unwrap();
    let tie_z = parse_repo_index(
        r#"{
            "schema": 1,
            "repo_id": "z-mirror",
            "packages": [
                {"id": "org.example.ver", "version": "1.0.0"},
                {"id": "org.example.tie", "version": "1.0.0"}
            ]
        }"#,
    )
    .unwrap();
    let tie_a = parse_repo_index(
        r#"{
            "schema": 1,
            "repo_id": "a-mirror",
            "packages": [
                {"id": "org.example.tie", "version": "1.0.0"}
            ]
        }"#,
    )
    .unwrap();

    let merged =
        merge_indexes_by_priority(&[(10, low_repo), (100, high_repo), (10, tie_z), (10, tie_a)]);
    let ids: Vec<&str> = merged.iter().map(|m| m.entry.id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "org.example.only-low",
            "org.example.prio",
            "org.example.tie",
            "org.example.ver",
        ]
    );

    // Higher priority beats newer version.
    assert_eq!(merged[1].repo_id, "official");
    assert_eq!(merged[1].entry.version, Version::new(1, 5, 0));

    // Equal priority & version breaks ties by smaller repo_id (`a-mirror` < `z-mirror`).
    assert_eq!(merged[2].repo_id, "a-mirror");

    // Equal priority selects higher version (`2.0.0` > `1.0.0`).
    assert_eq!(merged[3].repo_id, "community");
    assert_eq!(merged[3].entry.version, Version::new(2, 0, 0));
}

fn install_fixture(handle: &mut EngineHandle, id: &str, version: &str) {
    let payload = PackagePayload {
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
            contents: b"bin".to_vec(),
            is_config: false,
            config_policy: None,
        }],
    };
    handle.install(&payload).unwrap();
}

fn upgrade_candidates() -> Vec<PackageCandidate> {
    vec![
        PackageCandidate {
            id: "org.example.ok".into(),
            version: Version::new(3, 0, 0),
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
            id: "org.example.ok".into(),
            version: Version::new(1, 5, 0),
            repo_id: "official".into(),
            repo_priority: 100,
            architectures: vec![Arch::Arm64],
            abi_requires: vec![AbiRequirement {
                name: "libdepot".into(),
                version_req: VersionReq::parse("^0.1.0").unwrap(),
                arch: Some(Arch::Arm64),
            }],
            provides: vec![],
            replaces: vec![],
            dependencies: vec![],
            conflicts: vec![],
        },
        PackageCandidate {
            id: "org.example.held".into(),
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
        PackageCandidate {
            id: "org.example.wrong-arch".into(),
            version: Version::new(2, 0, 0),
            repo_id: "official".into(),
            repo_priority: 100,
            architectures: vec![Arch::X86_64],
            abi_requires: vec![],
            provides: vec![],
            replaces: vec![],
            dependencies: vec![],
            conflicts: vec![],
        },
        PackageCandidate {
            id: "org.example.wrong-abi".into(),
            version: Version::new(2, 0, 0),
            repo_id: "official".into(),
            repo_priority: 100,
            architectures: vec![Arch::Arm64],
            abi_requires: vec![AbiRequirement {
                name: "libdepot".into(),
                version_req: VersionReq::parse("^2.0.0").unwrap(),
                arch: None,
            }],
            provides: vec![],
            replaces: vec![],
            dependencies: vec![],
            conflicts: vec![],
        },
        PackageCandidate {
            id: "org.example.current".into(),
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
    ]
}

#[test]
fn plan_upgrade_all_skips_held_and_incompatible_candidates() {
    let dir = TempDir::new().unwrap();
    let mut handle = EngineHandle::open(dir.path(), Arch::Arm64).unwrap();

    for (id, ver) in [
        ("org.example.ok", "1.0.0"),
        ("org.example.held", "1.0.0"),
        ("org.example.wrong-arch", "1.0.0"),
        ("org.example.wrong-abi", "1.0.0"),
        ("org.example.current", "2.0.0"),
    ] {
        install_fixture(&mut handle, id, ver);
    }
    handle.hold("org.example.held", Some("pinned")).unwrap();

    let installed = [
        "org.example.ok",
        "org.example.held",
        "org.example.wrong-arch",
        "org.example.wrong-abi",
        "org.example.current",
    ]
    .into_iter()
    .map(|id| handle.get_installed(id).unwrap().unwrap())
    .collect::<Vec<_>>();
    let candidates = upgrade_candidates();

    let abis = vec![AbiProvider {
        name: "libdepot".into(),
        version: Version::new(0, 1, 0),
        arch: Arch::Arm64,
    }];

    let plan = handle
        .plan_upgrade_all(&installed, &candidates, &abis)
        .unwrap();
    assert_eq!(plan.len(), 1);
    assert_eq!(plan[0].package_id, "org.example.ok");
    assert_eq!(plan[0].from_version, Version::new(1, 0, 0));
    assert_eq!(plan[0].to_version, Version::new(1, 5, 0));
    assert_eq!(plan[0].repo_id, "official");

    handle.cancel();
    assert!(matches!(
        handle.plan_upgrade_all(&installed, &candidates, &abis),
        Err(EngineError::Cancelled)
    ));
}
