// SPDX-License-Identifier: GPL-3.0-or-later

//! Read-only F-Droid `index-v2.json` compatibility adapter.
//!
//! Normalizes F-Droid v2 package entries into [`RepoIndex`] / [`RepoIndexEntry`]
//! records while preserving repository-specific trust rules:
//! - NO default third-party repositories are enabled.
//! - Plaintext `http://` repository URLs are strictly rejected (`https://` and `file://` only).
//! - All relative asset/file paths are validated with `depot_core::archive::validate_and_normalize_path`.
//! - Optional metadata URLs (`webSite`/`sourceCode`) allow `https://` only.
//! - Malformed SHA-256 digests are rejected.

use std::collections::BTreeMap;

use semver::Version;
use serde::Deserialize;
use url::Url;

use crate::abi::Arch;
use crate::error::{EngineError, Result};
use crate::repo::{RepoIndex, RepoIndexEntry};
use crate::trust::validate_repo_url;

#[derive(Debug, Deserialize)]
struct FdroidIndexV2 {
    #[serde(default)]
    repo: Option<FdroidRepoMeta>,
    #[serde(default)]
    packages: BTreeMap<String, FdroidPackageV2>,
}

#[derive(Debug, Deserialize)]
struct FdroidRepoMeta {
    #[serde(default)]
    address: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FdroidPackageV2 {
    #[serde(default)]
    metadata: FdroidMetadataV2,
    #[serde(default)]
    versions: BTreeMap<String, FdroidVersionV2>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FdroidMetadataV2 {
    #[serde(default)]
    name: Option<LocalizedText>,
    #[serde(default)]
    summary: Option<LocalizedText>,
    #[serde(default)]
    author_name: Option<String>,
    #[serde(default)]
    license: Option<String>,
    #[serde(default)]
    web_site: Option<String>,
    #[serde(default)]
    homepage: Option<String>,
    #[serde(default)]
    source_code: Option<String>,
    #[serde(default)]
    icon: Option<LocalizedAsset>,
    #[serde(default)]
    screenshots: Option<FdroidScreenshotsV2>,
    #[serde(default)]
    changelog: Option<String>,
    #[serde(default)]
    added: Option<i64>,
    #[serde(default)]
    last_updated: Option<i64>,
    #[serde(default)]
    categories: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct FdroidScreenshotsV2 {
    #[serde(default)]
    phone: Option<LocalizedAssetList>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum LocalizedAssetList {
    Plain(Vec<FdroidAssetRef>),
    Map(BTreeMap<String, Vec<FdroidAssetRef>>),
}

impl LocalizedAssetList {
    fn pick(&self) -> Vec<&FdroidAssetRef> {
        match self {
            Self::Plain(list) => list.iter().collect(),
            Self::Map(map) => map
                .get("en-US")
                .or_else(|| map.get("en"))
                .or_else(|| map.values().next())
                .map_or_else(Vec::new, |v| v.iter().collect()),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum LocalizedAsset {
    Plain(FdroidAssetRef),
    Map(BTreeMap<String, FdroidAssetRef>),
}

impl LocalizedAsset {
    fn pick(&self) -> Option<&FdroidAssetRef> {
        match self {
            Self::Plain(a) => Some(a),
            Self::Map(map) => map
                .get("en-US")
                .or_else(|| map.get("en"))
                .or_else(|| map.values().next()),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum FdroidAssetRef {
    Path(String),
    Object { name: String },
}

impl FdroidAssetRef {
    fn raw_name(&self) -> &str {
        match self {
            Self::Path(s) => s.as_str(),
            Self::Object { name } => name.as_str(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum LocalizedText {
    Plain(String),
    Map(BTreeMap<String, String>),
}

impl LocalizedText {
    fn pick(&self) -> Option<String> {
        match self {
            Self::Plain(s) => {
                let t = s.trim();
                (!t.is_empty()).then(|| t.to_string())
            }
            Self::Map(map) => map
                .get("en-US")
                .or_else(|| map.get("en"))
                .or_else(|| map.values().next())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FdroidVersionV2 {
    manifest: FdroidManifestV2,
    file: FdroidFileV2,
    #[serde(default)]
    whats_new: Option<LocalizedText>,
    #[serde(default)]
    added: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FdroidManifestV2 {
    version_name: String,
    #[serde(default)]
    version_code: u64,
    #[serde(default)]
    nativecode: Vec<String>,
    #[serde(default)]
    uses_sdk: Option<FdroidUsesSdkV2>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FdroidUsesSdkV2 {
    #[serde(default)]
    min_sdk_version: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct FdroidFileV2 {
    name: String,
    sha256: String,
    #[serde(default)]
    size: u64,
}

fn validate_sha256_hex(raw: &str, package_id: &str) -> Result<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let ok = trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit());
    if !ok {
        return Err(EngineError::InvalidRepoConfig(format!(
            "F-Droid package '{package_id}' has invalid sha256 digest '{raw}'"
        )));
    }
    Ok(trimmed)
}

fn normalize_asset_path(raw: &str, pkg_id: &str, field: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.starts_with("https://") {
        let _ = Url::parse(trimmed).map_err(|e| {
            EngineError::InvalidRepoConfig(format!(
                "F-Droid package '{pkg_id}' has invalid {field} URL '{trimmed}': {e}"
            ))
        })?;
        return Ok(trimmed.to_string());
    }
    let stripped = trimmed.strip_prefix('/').unwrap_or(trimmed);
    depot_core::archive::validate_and_normalize_path(stripped).map_err(|e| {
        EngineError::InvalidRepoConfig(format!(
            "F-Droid package '{pkg_id}' has unsafe {field} path '{raw}': {e}"
        ))
    })
}

fn validate_optional_https_url(
    raw: Option<&str>,
    pkg_id: &str,
    field: &str,
) -> Result<Option<String>> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let parsed = Url::parse(s).map_err(|e| {
        EngineError::InvalidRepoConfig(format!(
            "F-Droid package '{pkg_id}' has invalid {field} URL '{s}': {e}"
        ))
    })?;
    if parsed.scheme() != "https" {
        return Err(EngineError::InvalidRepoConfig(format!(
            "F-Droid package '{pkg_id}' {field} must use https://, got '{}'",
            parsed.scheme()
        )));
    }
    Ok(Some(s.to_string()))
}

fn parse_fdroid_version(raw: &str, version_code: u64) -> Version {
    let trimmed = raw.trim().trim_start_matches('v');
    if let Ok(v) = Version::parse(trimmed) {
        return v;
    }
    let mut parts = trimmed.split('.').take(3);
    let major = parts.next().and_then(|s| s.parse::<u64>().ok());
    let minor = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let patch = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    if let Some(maj) = major {
        return Version::new(maj, minor, patch);
    }
    Version::new(0, 0, version_code)
}

fn normalize_nativecode(codes: &[String]) -> Vec<Arch> {
    let mut out = Vec::new();
    for code in codes {
        if let Ok(arch) = Arch::parse(code) {
            if !out.contains(&arch) {
                out.push(arch);
            }
        }
    }
    out.sort();
    out
}

fn extract_screenshots(meta: &FdroidMetadataV2, pkg_id: &str) -> Result<Vec<String>> {
    let mut screenshots = Vec::new();
    if let Some(phone) = meta.screenshots.as_ref().and_then(|s| s.phone.as_ref()) {
        for asset in phone.pick() {
            let norm = normalize_asset_path(asset.raw_name(), pkg_id, "screenshot")?;
            if !screenshots.contains(&norm) {
                screenshots.push(norm);
            }
        }
    }
    Ok(screenshots)
}

fn trim_non_empty(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn build_repo_entry(pkg_id: String, pkg: FdroidPackageV2) -> Result<Option<RepoIndexEntry>> {
    let Some((_, latest)) = pkg
        .versions
        .into_iter()
        .max_by_key(|(_, v)| v.manifest.version_code)
    else {
        return Ok(None);
    };
    let sha256 = validate_sha256_hex(&latest.file.sha256, &pkg_id)?;
    let _ = latest.file.size;
    let target_path = normalize_asset_path(&latest.file.name, &pkg_id, "target")?;
    let version = parse_fdroid_version(&latest.manifest.version_name, latest.manifest.version_code);
    let name = pkg
        .metadata
        .name
        .as_ref()
        .and_then(LocalizedText::pick)
        .unwrap_or_else(|| pkg_id.clone());
    let description = pkg.metadata.summary.as_ref().and_then(LocalizedText::pick);
    let homepage = validate_optional_https_url(
        pkg.metadata
            .web_site
            .as_deref()
            .or(pkg.metadata.homepage.as_deref()),
        &pkg_id,
        "homepage",
    )?;
    let source_code =
        validate_optional_https_url(pkg.metadata.source_code.as_deref(), &pkg_id, "sourceCode")?;
    let icon = match pkg.metadata.icon.as_ref().and_then(LocalizedAsset::pick) {
        Some(a) => Some(normalize_asset_path(a.raw_name(), &pkg_id, "icon")?),
        None => None,
    };
    let screenshots = extract_screenshots(&pkg.metadata, &pkg_id)?;
    let changelog = latest
        .whats_new
        .as_ref()
        .and_then(LocalizedText::pick)
        .or_else(|| trim_non_empty(pkg.metadata.changelog.as_deref()));
    let author = trim_non_empty(pkg.metadata.author_name.as_deref());
    let license = trim_non_empty(pkg.metadata.license.as_deref());
    let primary_category = pkg
        .metadata
        .categories
        .first()
        .cloned()
        .unwrap_or_else(|| "apps".into());
    let tags = pkg.metadata.categories.into_iter().skip(1).collect();

    Ok(Some(RepoIndexEntry {
        id: pkg_id,
        name,
        version,
        primary_category,
        tags,
        target_path,
        sha256: Some(sha256),
        architectures: normalize_nativecode(&latest.manifest.nativecode),
        abi_requires: Vec::new(),
        description,
        author,
        license,
        homepage,
        source_code,
        icon,
        screenshots,
        changelog,
        added_ms: pkg.metadata.added.or(latest.added),
        last_updated_ms: pkg.metadata.last_updated,
        min_sdk_version: latest
            .manifest
            .uses_sdk
            .as_ref()
            .and_then(|u| u.min_sdk_version),
    }))
}

/// Parse an F-Droid `index-v2.json` document into a normalized [`RepoIndex`].
///
/// Validates:
/// - `repo_url` (and `repo.address` if present in the JSON) use `https://` or `file://` ONLY.
/// - `file.name`, `icon`, and `screenshots` are validated with `validate_and_normalize_path`
///   (or `https://` URLs for visual assets).
/// - `webSite`/`homepage` and `sourceCode` use `https://` ONLY when provided.
/// - Every selected file entry carries a valid 64-hex-character `sha256` digest.
///
/// # Errors
/// Returns [`EngineError::InvalidRepoConfig`] on unsafe URLs, unsafe paths, malformed digests,
/// or invalid JSON structure.
pub fn parse_fdroid_index_v2(repo_id: &str, repo_url: &Url, input: &str) -> Result<RepoIndex> {
    if repo_id.trim().is_empty() {
        return Err(EngineError::InvalidRepoConfig(
            "F-Droid repo_id must not be empty".into(),
        ));
    }
    validate_repo_url(repo_id, repo_url)?;

    let parsed: FdroidIndexV2 = serde_json::from_str(input)?;
    if let Some(meta) = &parsed.repo {
        if let Some(addr) = &meta.address {
            let parsed_addr = Url::parse(addr).map_err(|e| {
                EngineError::InvalidRepoConfig(format!(
                    "F-Droid repo '{repo_id}' has invalid address '{addr}': {e}"
                ))
            })?;
            validate_repo_url(repo_id, &parsed_addr)?;
        }
    }

    let mut packages = Vec::new();
    for (pkg_id, pkg) in parsed.packages {
        if let Some(entry) = build_repo_entry(pkg_id, pkg)? {
            packages.push(entry);
        }
    }

    Ok(RepoIndex {
        schema: 1,
        repo_id: repo_id.to_string(),
        packages,
    })
}
