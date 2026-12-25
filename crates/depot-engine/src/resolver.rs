// SPDX-License-Identifier: GPL-3.0-or-later

//! Dependency resolution built on [`pubgrub`].
//!
//! Supports:
//! - `SemVer` constraints translated to `PubGrub` [`Ranges`].
//! - Required and optional dependencies (optional deps are included only when enabled).
//! - Explicit package conflicts (modeled as incompatible `PubGrub` constraints).
//! - ABI and architecture constraints checked before admitting candidate versions.
//! - Deterministic repository priority ordering (higher priority repo wins).

use std::collections::{BTreeMap, BTreeSet};

use pubgrub::{
    DefaultStringReporter, Dependencies, DependencyConstraints, DependencyProvider,
    Map as PubGrubMap, PackageResolutionStatistics, Ranges, Reporter,
};
use semver::{Comparator, Op, Version, VersionReq};
use serde::{Deserialize, Serialize};

use crate::abi::{check_abi_compatible, check_arch_compatible, AbiProvider, AbiRequirement, Arch};
use crate::error::{EngineError, Result};

/// Dependency edge declared by a package version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencySpec {
    /// Target package ID.
    pub package_id: String,
    /// Required `SemVer` version constraint.
    pub version_req: VersionReq,
    /// Whether this dependency is optional (nonessential).
    #[serde(default)]
    pub optional: bool,
}

/// Explicit conflict declared by a package version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictSpec {
    /// Conflicting package ID.
    pub package_id: String,
    /// Version range of the conflicting package that cannot coexist.
    pub version_req: VersionReq,
}

/// Metadata for a single candidate package version available from a repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageCandidate {
    /// Package identifier.
    pub id: String,
    /// Package `SemVer` version.
    pub version: Version,
    /// Repository ID offering this candidate.
    pub repo_id: String,
    /// Explicit repository priority (higher wins).
    pub repo_priority: i32,
    /// Supported target architectures (empty = architecture-independent).
    pub architectures: Vec<Arch>,
    /// Optional ABI requirements (e.g. `libdepot >= 0.1.0, < 0.2.0`).
    pub abi_requires: Vec<AbiRequirement>,
    /// Declared dependencies (required and optional).
    pub dependencies: Vec<DependencySpec>,
    /// Declared conflicts with other packages.
    pub conflicts: Vec<ConflictSpec>,
}

/// Options controlling dependency resolution.
#[derive(Debug, Clone)]
pub struct ResolveOptions {
    /// Target host architecture.
    pub host_arch: Arch,
    /// Shared-library ABIs provided by the target environment.
    pub available_abis: Vec<AbiProvider>,
    /// Package IDs whose optional dependencies should be enabled (keyed as `"pkg_id"` -> dep IDs).
    pub enabled_optional: BTreeMap<String, BTreeSet<String>>,
}

/// A single resolved package selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPackage {
    /// Selected package ID.
    pub id: String,
    /// Selected `SemVer` version.
    pub version: Version,
    /// Repository ID chosen for this version.
    pub repo_id: String,
}

/// Convert a [`semver::VersionReq`] into a [`pubgrub::Ranges<Version>`].
#[must_use]
pub fn version_req_to_ranges(req: &VersionReq) -> Ranges<Version> {
    if req.comparators.is_empty() {
        return Ranges::full();
    }
    let mut combined = Ranges::full();
    for comp in &req.comparators {
        combined = combined.intersection(&comparator_to_ranges(comp));
    }
    combined
}

fn comparator_to_ranges(comp: &Comparator) -> Ranges<Version> {
    let major = comp.major;
    let minor = comp.minor;
    let patch = comp.patch;
    let pre = comp.pre.clone();
    let base = Version {
        major,
        minor: minor.unwrap_or(0),
        patch: patch.unwrap_or(0),
        pre,
        build: semver::BuildMetadata::EMPTY,
    };

    match comp.op {
        Op::Exact => match (minor, patch) {
            (Some(_), Some(_)) => Ranges::singleton(base),
            (Some(m), None) => {
                Ranges::between(Version::new(major, m, 0), Version::new(major, m + 1, 0))
            }
            (None, _) => Ranges::between(Version::new(major, 0, 0), Version::new(major + 1, 0, 0)),
        },
        Op::Greater => match (minor, patch) {
            (Some(_), Some(_)) => Ranges::strictly_higher_than(base),
            (Some(m), None) => Ranges::higher_than(Version::new(major, m + 1, 0)),
            (None, _) => Ranges::higher_than(Version::new(major + 1, 0, 0)),
        },
        Op::GreaterEq => Ranges::higher_than(base),
        Op::Less => Ranges::strictly_lower_than(base),
        Op::LessEq => match (minor, patch) {
            (Some(_), Some(_)) => Ranges::lower_than(base),
            (Some(m), None) => Ranges::strictly_lower_than(Version::new(major, m + 1, 0)),
            (None, _) => Ranges::strictly_lower_than(Version::new(major + 1, 0, 0)),
        },
        Op::Tilde => {
            let upper = match (minor, patch) {
                (Some(m), Some(_) | None) => Version::new(major, m + 1, 0),
                (None, _) => Version::new(major + 1, 0, 0),
            };
            Ranges::between(base, upper)
        }
        Op::Caret | Op::Wildcard => {
            let upper = if comp.op == Op::Wildcard {
                match (minor, patch) {
                    (Some(m), Some(_)) => Version::new(major, m, base.patch + 1),
                    (Some(m), None) => Version::new(major, m + 1, 0),
                    (None, _) => Version::new(major + 1, 0, 0),
                }
            } else if major > 0 {
                Version::new(major + 1, 0, 0)
            } else if let Some(m) = minor {
                if m > 0 {
                    Version::new(0, m + 1, 0)
                } else if let Some(p) = patch {
                    Version::new(0, 0, p + 1)
                } else {
                    Version::new(0, 1, 0)
                }
            } else {
                Version::new(1, 0, 0)
            };
            Ranges::between(base, upper)
        }
        _ => Ranges::full(),
    }
}

/// Internal `PubGrub` dependency provider backed by preloaded repository candidates.
struct CatalogProvider<'a> {
    /// Map from package ID -> list of compatible candidates sorted by priority/version.
    candidates: BTreeMap<String, Vec<&'a PackageCandidate>>,
    /// Requested root dependencies.
    roots: Vec<(String, VersionReq)>,
    /// Options for optional dependencies.
    options: &'a ResolveOptions,
}

impl<'a> CatalogProvider<'a> {
    fn new(
        all_candidates: &'a [PackageCandidate],
        roots: Vec<(String, VersionReq)>,
        options: &'a ResolveOptions,
    ) -> Self {
        let mut by_id: BTreeMap<String, Vec<&'a PackageCandidate>> = BTreeMap::new();
        for cand in all_candidates {
            if check_arch_compatible(&cand.architectures, options.host_arch).is_err() {
                continue;
            }
            let abi_ok = cand.abi_requires.iter().all(|req| {
                options
                    .available_abis
                    .iter()
                    .any(|prov| check_abi_compatible(prov, req).is_ok())
            });
            if !abi_ok {
                continue;
            }
            by_id.entry(cand.id.clone()).or_default().push(cand);
        }

        // Order each package's candidates by: repo priority desc, version desc, repo_id asc.
        // Deduplicate by version keeping the highest-priority repository's offering.
        for list in by_id.values_mut() {
            list.sort_by(|a, b| {
                b.repo_priority
                    .cmp(&a.repo_priority)
                    .then_with(|| b.version.cmp(&a.version))
                    .then_with(|| a.repo_id.cmp(&b.repo_id))
            });
            let mut seen_versions = BTreeSet::new();
            list.retain(|c| seen_versions.insert(c.version.clone()));
        }

        Self {
            candidates: by_id,
            roots,
            options,
        }
    }

    fn find_candidate(&self, id: &str, version: &Version) -> Option<&'a PackageCandidate> {
        self.candidates
            .get(id)?
            .iter()
            .copied()
            .find(|c| &c.version == version)
    }
}

const VIRTUAL_ROOT: &str = "__depot_root__";

impl DependencyProvider for CatalogProvider<'_> {
    type P = String;
    type V = Version;
    type VS = Ranges<Version>;
    type M = String;
    type Err = std::convert::Infallible;
    type Priority = (u32, std::cmp::Reverse<usize>);

    fn prioritize(
        &self,
        package: &Self::P,
        range: &Self::VS,
        package_conflicts_counts: &PackageResolutionStatistics,
    ) -> Self::Priority {
        if package == VIRTUAL_ROOT {
            return (u32::MAX, std::cmp::Reverse(0));
        }
        let matching = self.candidates.get(package).map_or(0, |list| {
            list.iter().filter(|c| range.contains(&c.version)).count()
        });
        (
            package_conflicts_counts.conflict_count(),
            std::cmp::Reverse(matching),
        )
    }

    fn choose_version(
        &self,
        package: &Self::P,
        range: &Self::VS,
    ) -> std::result::Result<Option<Self::V>, Self::Err> {
        if package == VIRTUAL_ROOT {
            return Ok(Some(Version::new(0, 0, 0)));
        }
        let chosen = self.candidates.get(package).and_then(|list| {
            list.iter()
                .find(|c| range.contains(&c.version))
                .map(|c| c.version.clone())
        });
        Ok(chosen)
    }

    fn get_dependencies(
        &self,
        package: &Self::P,
        version: &Self::V,
    ) -> std::result::Result<Dependencies<Self::P, Self::VS, Self::M>, Self::Err> {
        if package == VIRTUAL_ROOT {
            let mut deps = DependencyConstraints::default();
            for (pkg_id, req) in &self.roots {
                let r = version_req_to_ranges(req);
                deps.entry(pkg_id.clone())
                    .and_modify(|existing: &mut Ranges<Version>| {
                        *existing = existing.intersection(&r);
                    })
                    .or_insert(r);
            }
            return Ok(Dependencies::Available(deps));
        }

        let Some(cand) = self.find_candidate(package, version) else {
            return Ok(Dependencies::Unavailable(format!(
                "no compatible candidate for {package} {version}"
            )));
        };

        let mut deps = DependencyConstraints::default();
        let enabled_opt = self.options.enabled_optional.get(package);

        for dep in &cand.dependencies {
            if dep.optional {
                let opt_on = enabled_opt.is_some_and(|set| set.contains(&dep.package_id));
                if !opt_on {
                    continue;
                }
            }
            let r = version_req_to_ranges(&dep.version_req);
            deps.entry(dep.package_id.clone())
                .and_modify(|existing: &mut Ranges<Version>| *existing = existing.intersection(&r))
                .or_insert(r);
        }

        for conflict in &cand.conflicts {
            let forbidden = version_req_to_ranges(&conflict.version_req);
            let allowed = forbidden.complement();
            if allowed.is_empty() {
                return Ok(Dependencies::Unavailable(format!(
                    "{package} {version} conflicts unconditionally with {}",
                    conflict.package_id
                )));
            }
            // Note: in PubGrub, adding a constraint on a package forces it to be present.
            // Only emit a negative range restriction if the conflicting package is already
            // requested in `deps` or exists in the graph; otherwise check post-solution conflicts.
            if let Some(existing) = deps.get_mut(&conflict.package_id) {
                *existing = existing.intersection(&allowed);
            }
        }

        Ok(Dependencies::Available(deps))
    }
}

/// Resolve a set of root package requests against available repository candidates.
///
/// # Errors
/// Returns [`EngineError::ResolutionFailed`] if no valid solution satisfies all
/// version constraints, optional dependencies, conflicts, architecture, and ABI requirements.
pub fn resolve(
    candidates: &[PackageCandidate],
    requests: &[(String, VersionReq)],
    options: &ResolveOptions,
) -> Result<Vec<ResolvedPackage>> {
    // Reject empty requests cleanly.
    if requests.is_empty() {
        return Ok(Vec::new());
    }

    // Check if any requested package has zero candidates matching arch/ABI so errors are crisp.
    let provider = CatalogProvider::new(candidates, requests.to_vec(), options);
    for (req_id, _) in requests {
        if !provider.candidates.contains_key(req_id) {
            return Err(EngineError::ResolutionFailed(format!(
                "no compatible candidate found for '{req_id}' on arch {}",
                options.host_arch.as_str()
            )));
        }
    }

    let solution = pubgrub::resolve(&provider, VIRTUAL_ROOT.to_string(), Version::new(0, 0, 0))
        .map_err(|err| match err {
            pubgrub::PubGrubError::NoSolution(mut derivation) => {
                derivation.collapse_no_versions();
                EngineError::ResolutionFailed(DefaultStringReporter::report(&derivation))
            }
            other => EngineError::ResolutionFailed(other.to_string()),
        })?;

    // Verify mutual conflict freedom across the full resolved set.
    let selected: PubGrubMap<String, Version> = solution
        .into_iter()
        .filter(|(id, _)| id != VIRTUAL_ROOT)
        .collect();

    let mut result = Vec::with_capacity(selected.len());
    for (id, version) in &selected {
        let cand = provider.find_candidate(id, version).ok_or_else(|| {
            EngineError::ResolutionFailed(format!("missing candidate {id} {version}"))
        })?;
        for conflict in &cand.conflicts {
            if let Some(other_ver) = selected.get(&conflict.package_id) {
                if conflict.version_req.matches(other_ver) {
                    return Err(EngineError::ResolutionFailed(format!(
                        "conflict: {id} {version} conflicts with {} {other_ver} (rule {})",
                        conflict.package_id, conflict.version_req
                    )));
                }
            }
        }
        result.push(ResolvedPackage {
            id: id.clone(),
            version: version.clone(),
            repo_id: cand.repo_id.clone(),
        });
    }

    result.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(result)
}
