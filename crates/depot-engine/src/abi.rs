// SPDX-License-Identifier: GPL-3.0-or-later

//! Shared-library ABI and architecture compatibility checks for `.dpk` packages.
//!
//! Canonical ABI mapping:
//! | Android ABI | Rust Android target | Depot `.dpk` arch |
//! |---|---|---|
//! | `arm64-v8a` | `aarch64-linux-android` | `arm64` |
//! | `x86_64` | `x86_64-linux-android` | `x86_64` |

use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};

use crate::error::{EngineError, Result};

/// Supported CPU architectures for Depot distributions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Arch {
    /// 64-bit ARM (`arm64-v8a` / `aarch64-linux-android` / `arm64`).
    Arm64,
    /// 64-bit x86 (`x86_64` / `x86_64-linux-android` / `x86_64`).
    X86_64,
}

impl Arch {
    /// Parse an architecture string from any canonical representation
    /// (`arm64`, `arm64-v8a`, `aarch64`, `aarch64-linux-android`,
    /// `x86_64`, `x86-64`, `amd64`, `x86_64-linux-android`).
    ///
    /// # Errors
    /// Returns [`EngineError::AbiMismatch`] if the architecture string is unrecognized.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "arm64" | "arm64-v8a" | "aarch64" | "aarch64-linux-android" => Ok(Self::Arm64),
            "x86_64" | "x86-64" | "amd64" | "x86_64-linux-android" => Ok(Self::X86_64),
            other => Err(EngineError::AbiMismatch(format!(
                "unsupported architecture '{other}'"
            ))),
        }
    }

    /// Return the canonical Depot `.dpk` architecture name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.dpk_arch()
    }

    /// Return the canonical Depot `.dpk` architecture name (`arm64` / `x86_64`).
    #[must_use]
    pub const fn dpk_arch(self) -> &'static str {
        match self {
            Self::Arm64 => "arm64",
            Self::X86_64 => "x86_64",
        }
    }

    /// Return the canonical Android ABI name (`arm64-v8a` / `x86_64`).
    #[must_use]
    pub const fn android_abi(self) -> &'static str {
        match self {
            Self::Arm64 => "arm64-v8a",
            Self::X86_64 => "x86_64",
        }
    }

    /// Return the canonical Rust Android target triple.
    #[must_use]
    pub const fn rust_android_target(self) -> &'static str {
        match self {
            Self::Arm64 => "aarch64-linux-android",
            Self::X86_64 => "x86_64-linux-android",
        }
    }
}

/// ABI provided by an installed shared library such as `libdepot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbiProvider {
    /// Logical ABI identifier (for example `"libdepot"`).
    pub name: String,
    /// Semantic version representing the exported ABI contract.
    pub version: Version,
    /// Architecture for which the binary is built.
    pub arch: Arch,
}

/// ABI requirement declared by a `.dpk` package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbiRequirement {
    /// Logical ABI identifier (for example `"libdepot"`).
    pub name: String,
    /// Required `SemVer` range against the provider's ABI version.
    pub version_req: VersionReq,
    /// Optional required architecture; when `None`, any supported arch satisfies the check
    /// if the package itself supports the host arch.
    pub arch: Option<Arch>,
}

/// Check whether `provider` satisfies `requirement`.
///
/// # Errors
/// Returns [`EngineError::AbiMismatch`] describing the mismatch when incompatible.
pub fn check_abi_compatible(provider: &AbiProvider, requirement: &AbiRequirement) -> Result<()> {
    if provider.name != requirement.name {
        return Err(EngineError::AbiMismatch(format!(
            "ABI name mismatch: expected '{}', found '{}'",
            requirement.name, provider.name
        )));
    }
    if let Some(required_arch) = requirement.arch {
        if provider.arch != required_arch {
            return Err(EngineError::AbiMismatch(format!(
                "ABI architecture mismatch for '{}': expected {}, found {}",
                requirement.name,
                required_arch.as_str(),
                provider.arch.as_str()
            )));
        }
    }
    if !requirement.version_req.matches(&provider.version) {
        return Err(EngineError::AbiMismatch(format!(
            "ABI version mismatch for '{}': requirement '{}' not satisfied by {}",
            requirement.name, requirement.version_req, provider.version
        )));
    }
    Ok(())
}

/// Verify that a package's declared architectures include `host_arch`.
/// Empty `declared` means architecture-independent (`any`).
///
/// # Errors
/// Returns [`EngineError::AbiMismatch`] if `declared` is non-empty and does not include `host_arch`.
pub fn check_arch_compatible(declared: &[Arch], host_arch: Arch) -> Result<()> {
    if declared.is_empty() || declared.contains(&host_arch) {
        return Ok(());
    }
    let supported = declared
        .iter()
        .map(|a| a.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    Err(EngineError::AbiMismatch(format!(
        "package supports [{supported}], host is {}",
        host_arch.as_str()
    )))
}
