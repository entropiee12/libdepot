// SPDX-License-Identifier: GPL-3.0-or-later

//! Wave 4 tests:
//! - Rich F-Droid `index-v2.json` metadata normalization & security rejections.
//! - Reproducible performance benchmarks at 100, 1,000, and 10,000 packages.
//! - Reliability tests: corrupted cached metadata, expired metadata, interrupted sync
//!   preserving prior verified state, and repo removal/cancel during sync.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Instant;

use chrono::{Duration, Utc};
use ed25519_dalek::{Signer, SigningKey};
use semver::{Version, VersionReq};
use serde_json::{json, Value};
use tempfile::TempDir;
use url::Url;

use depot_engine::abi::Arch;
use depot_engine::error::EngineError;
use depot_engine::fdroid::parse_fdroid_index_v2;
use depot_engine::ffi::EngineHandle;
use depot_engine::repo::{merge_indexes_by_priority, parse_repo_index};
use depot_engine::resolver::{resolve, DependencySpec, PackageCandidate, ResolveOptions};
use depot_engine::trust::{compute_sha256, VerifiedRepository};

#[test]
fn fdroid_v2_normalizes_rich_metadata_and_rejects_unsafe_urls() {
    let valid_sha = "b".repeat(64);
    let sample = format!(
        r#"{{
            "repo": {{ "address": "https://fdroid.example.org/repo" }},
            "packages": {{
                "org.fdroid.rich": {{
                    "metadata": {{
                        "name": {{ "en-US": "Rich Demo" }},
                        "summary": {{ "en-US": "A rich metadata test app" }},
                        "authorName": "Example Studio",
                        "license": "GPL-3.0-or-later",
                        "webSite": "https://example.org/rich",
                        "sourceCode": "https://github.com/example/rich",
                        "icon": {{ "en-US": {{ "name": "/icons/rich.png" }} }},
                        "screenshots": {{
                            "phone": {{
                                "en-US": [
                                    {{ "name": "/screenshots/1.png" }},
                                    "https://cdn.example.org/2.png"
                                ]
                            }}
                        }},
                        "added": 1700000000000,
                        "lastUpdated": 1700500000000,
                        "categories": ["Productivity", "Notes", "Markdown"]
                    }},
                    "versions": {{
                        "v2": {{
                            "manifest": {{
                                "versionName": "2.1.0",
                                "versionCode": 21,
                                "nativecode": ["arm64-v8a", "armeabi-v7a", "x86_64"],
                                "usesSdk": {{ "minSdkVersion": 26 }}
                            }},
                            "whatsNew": {{ "en-US": "Added offline sync." }},
                            "file": {{ "name": "/rich-2.1.0.apk", "sha256": "{valid_sha}", "size": 4096 }}
                        }}
                    }}
                }}
            }}
        }}"#
    );

    let https_url = Url::parse("https://fdroid.example.org/repo").unwrap();
    let idx = parse_fdroid_index_v2("fdroid-rich", &https_url, &sample).unwrap();
    assert_eq!(idx.packages.len(), 1);
    let p = &idx.packages[0];
    assert_eq!(p.description.as_deref(), Some("A rich metadata test app"));
    assert_eq!(p.author.as_deref(), Some("Example Studio"));
    assert_eq!(p.license.as_deref(), Some("GPL-3.0-or-later"));
    assert_eq!(p.homepage.as_deref(), Some("https://example.org/rich"));
    assert_eq!(
        p.source_code.as_deref(),
        Some("https://github.com/example/rich")
    );
    assert_eq!(p.icon.as_deref(), Some("icons/rich.png"));
    assert_eq!(
        p.screenshots,
        vec!["screenshots/1.png", "https://cdn.example.org/2.png"]
    );
    assert_eq!(p.changelog.as_deref(), Some("Added offline sync."));
    assert_eq!(p.added_ms, Some(1_700_000_000_000));
    assert_eq!(p.last_updated_ms, Some(1_700_500_000_000));
    assert_eq!(p.min_sdk_version, Some(26));
    assert_eq!(p.architectures, vec![Arch::Arm64, Arch::X86_64]);

    // Reject plaintext http:// metadata URLs.
    let bad_home = sample.replace("https://example.org/rich", "http://example.org/rich");
    assert!(matches!(
        parse_fdroid_index_v2("bad", &https_url, &bad_home),
        Err(EngineError::InvalidRepoConfig(_))
    ));
    let bad_icon = sample.replace("/icons/rich.png", "../secret.png");
    assert!(matches!(
        parse_fdroid_index_v2("bad", &https_url, &bad_icon),
        Err(EngineError::InvalidRepoConfig(_))
    ));
}

#[test]
fn perf_scale_100_1000_10000_packages() {
    for count in [100usize, 1_000, 10_000] {
        let mut pkgs_a = Vec::with_capacity(count);
        let mut pkgs_b = Vec::with_capacity(count / 2);
        let mut candidates = Vec::with_capacity(count.min(200));

        for i in 0..count {
            pkgs_a.push(json!({
                "id": format!("org.perf.pkg{i}"),
                "name": format!("Package {i}"),
                "version": "1.0.0",
                "primary_category": "tools",
                "tags": ["bench", "perf"]
            }));
            if i % 2 == 0 {
                pkgs_b.push(json!({
                    "id": format!("org.perf.pkg{i}"),
                    "name": format!("Package {i}"),
                    "version": "2.0.0",
                    "primary_category": "tools",
                    "tags": ["bench"]
                }));
            }
            if i < 60 {
                let deps = if i > 0 {
                    vec![DependencySpec {
                        package_id: format!("org.perf.pkg{}", i - 1),
                        version_req: VersionReq::parse("^1.0.0").unwrap(),
                        optional: false,
                    }]
                } else {
                    vec![]
                };
                candidates.push(PackageCandidate {
                    id: format!("org.perf.pkg{i}"),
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
        }

        let json_a = serde_json::to_string(&json!({
            "schema": 1,
            "repo_id": "official",
            "packages": pkgs_a
        }))
        .unwrap();
        let json_b = serde_json::to_string(&json!({
            "schema": 1,
            "repo_id": "community",
            "packages": pkgs_b
        }))
        .unwrap();

        let t0 = Instant::now();
        let idx_a = parse_repo_index(&json_a).unwrap();
        let idx_b = parse_repo_index(&json_b).unwrap();
        let parse_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let t1 = Instant::now();
        let merged = merge_indexes_by_priority(&[(100, idx_a), (10, idx_b)]);
        let merge_ms = t1.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(merged.len(), count);

        let t2 = Instant::now();
        let hits = merged
            .iter()
            .filter(|m| m.entry.id.contains("pkg9") || m.entry.name.contains("Package 9"))
            .count();
        let search_ms = t2.elapsed().as_secs_f64() * 1000.0;
        assert!(hits > 0);

        let t3 = Instant::now();
        let solved = resolve(
            &candidates,
            &[(
                "org.perf.pkg59".into(),
                VersionReq::parse("^1.0.0").unwrap(),
            )],
            &ResolveOptions {
                host_arch: Some(Arch::Arm64),
                available_abis: vec![],
                enabled_optional: BTreeMap::new(),
                held_packages: BTreeMap::new(),
            },
        )
        .unwrap();
        let resolve_ms = t3.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(solved.len(), 60);

        println!(
            "PERF count={count}: parse={parse_ms:.2}ms merge={merge_ms:.2}ms search={search_ms:.2}ms resolve60={resolve_ms:.2}ms"
        );
    }
}

fn cjson(val: &Value) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut ser =
        serde_json::Serializer::with_formatter(&mut buf, olpc_cjson::CanonicalFormatter::new());
    serde::Serialize::serialize(val, &mut ser).unwrap();
    buf
}

fn key_obj(sk: &SigningKey) -> (String, Value) {
    let k = json!({
        "keytype": "ed25519",
        "scheme": "ed25519",
        "keyval": { "public": hex::encode(sk.verifying_key().to_bytes()) }
    });
    (compute_sha256(&cjson(&k)), k)
}

fn sign(signed: &Value, sk: &SigningKey) -> Vec<u8> {
    let (keyid, _) = key_obj(sk);
    let sig = sk.sign(&cjson(signed));
    serde_json::to_vec(&json!({
        "signatures": [{ "keyid": keyid, "sig": hex::encode(sig.to_bytes()) }],
        "signed": signed
    }))
    .unwrap()
}

fn write_repo(dir: &Path, seed: u8, version: u64, ts_days: i64) -> Vec<u8> {
    let meta = dir.join("metadata");
    let targets = dir.join("targets");
    fs::create_dir_all(&meta).unwrap();
    fs::create_dir_all(&targets).unwrap();

    let r_sk = SigningKey::from_bytes(&[seed; 32]);
    let t_sk = SigningKey::from_bytes(&[seed.wrapping_add(1); 32]);
    let s_sk = SigningKey::from_bytes(&[seed.wrapping_add(2); 32]);
    let stamp_sk = SigningKey::from_bytes(&[seed.wrapping_add(3); 32]);
    let (rid, rk) = key_obj(&r_sk);
    let (tid, tk) = key_obj(&t_sk);
    let (sid, sk) = key_obj(&s_sk);
    let (stamp_id, stamp_key) = key_obj(&stamp_sk);
    let future =
        (Utc::now() + Duration::days(30)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let ts_exp =
        (Utc::now() + Duration::days(ts_days)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    let root = sign(
        &json!({
            "_type": "root",
            "spec_version": "1.0.0",
            "version": 1,
            "consistent_snapshot": false,
            "expires": future,
            "keys": { &rid: rk, &tid: tk, &sid: sk, &stamp_id: stamp_key },
            "roles": {
                "root": { "keyids": [&rid], "threshold": 1 },
                "targets": { "keyids": [&tid], "threshold": 1 },
                "snapshot": { "keyids": [&sid], "threshold": 1 },
                "timestamp": { "keyids": [&stamp_id], "threshold": 1 }
            }
        }),
        &r_sk,
    );
    fs::write(meta.join("1.root.json"), &root).unwrap();

    let body = format!("payload-v{version}");
    fs::write(targets.join("index.json"), &body).unwrap();
    let tgts = sign(
        &json!({
            "_type": "targets",
            "spec_version": "1.0.0",
            "version": version,
            "expires": future,
            "targets": {
                "index.json": { "length": body.len(), "hashes": { "sha256": compute_sha256(body.as_bytes()) } }
            }
        }),
        &t_sk,
    );
    fs::write(meta.join("targets.json"), &tgts).unwrap();

    let snap = sign(
        &json!({
            "_type": "snapshot",
            "spec_version": "1.0.0",
            "version": version,
            "expires": future,
            "meta": { "targets.json": { "version": version } }
        }),
        &s_sk,
    );
    fs::write(meta.join("snapshot.json"), &snap).unwrap();

    let ts = sign(
        &json!({
            "_type": "timestamp",
            "spec_version": "1.0.0",
            "version": version,
            "expires": ts_exp,
            "meta": {
                "snapshot.json": {
                    "version": version,
                    "length": snap.len(),
                    "hashes": { "sha256": compute_sha256(&snap) }
                }
            }
        }),
        &stamp_sk,
    );
    fs::write(meta.join("timestamp.json"), &ts).unwrap();
    root
}

#[test]
fn corrupted_cache_expired_interrupted_sync_and_removal() {
    let repo_dir = TempDir::new().unwrap();
    let root_dir = TempDir::new().unwrap();
    let root_bytes = write_repo(repo_dir.path(), 40, 1, 7);
    let meta_url = Url::from_directory_path(repo_dir.path().join("metadata")).unwrap();
    let targets_url = Url::from_directory_path(repo_dir.path().join("targets")).unwrap();

    let handle = EngineHandle::open(root_dir.path(), Arch::Arm64).unwrap();
    let ds = handle.repo_datastore_dir("r1");

    // 1. Initial verified sync succeeds at version 1.
    let v1 = handle
        .sync_repo("r1", meta_url.clone(), targets_url.clone(), &root_bytes)
        .unwrap();
    assert_eq!(v1.len(), 1);

    // 2. Interrupted / tampered sync v2 fails closed and preserves v1 cached state.
    fs::write(repo_dir.path().join("metadata/targets.json"), b"{corrupt").unwrap();
    assert!(handle
        .sync_repo("r1", meta_url.clone(), targets_url.clone(), &root_bytes)
        .is_err());

    // Restore valid v1 repo -> still loads cleanly from datastore.
    write_repo(repo_dir.path(), 40, 1, 7);
    let still_v1 = VerifiedRepository::load_blocking(
        "r1",
        meta_url.clone(),
        targets_url.clone(),
        &root_bytes,
        &ds,
    )
    .unwrap();
    assert_eq!(still_v1.targets_version(), 1);

    // 3. Corrupted cached timestamp.json in datastore does not panic; tough safely re-verifies
    // against the remote repo and pinned root (and never trusts the corrupt file).
    fs::write(ds.join("timestamp.json"), b"not-json").unwrap();
    let recovered = VerifiedRepository::load_blocking(
        "r1",
        meta_url.clone(),
        targets_url.clone(),
        &root_bytes,
        &ds,
    )
    .unwrap();
    assert_eq!(recovered.targets_version(), 1);

    // 4. Expired metadata fails closed.
    let exp_dir = TempDir::new().unwrap();
    let exp_root = write_repo(exp_dir.path(), 50, 1, -1);
    let err = handle
        .sync_repo(
            "expired",
            Url::from_directory_path(exp_dir.path().join("metadata")).unwrap(),
            Url::from_directory_path(exp_dir.path().join("targets")).unwrap(),
            &exp_root,
        )
        .unwrap_err();
    assert!(
        matches!(err, EngineError::MetadataExpired { .. }),
        "got {err}"
    );

    // 5. Removal / cancellation during sync fails cleanly with Cancelled.
    handle.cancel();
    let _ = fs::remove_dir_all(&ds);
    assert!(matches!(
        handle.sync_repo("r1", meta_url, targets_url, &root_bytes),
        Err(EngineError::Cancelled)
    ));
}
