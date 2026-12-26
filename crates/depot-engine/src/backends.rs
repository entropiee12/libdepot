// SPDX-License-Identifier: GPL-3.0-or-later

//! Capability-based backend trait so future platform backends can plug in
//! without changing frontend callers. `libdepot` owns the default isolated `.dpk` backend.

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::tx::{PackagePayload, TransactionManager, TransactionSummary};

/// Individual capability advertised by a [`PackageBackend`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendCapability {
    /// Supports isolated staging and transaction rollback recovery.
    AtomicStaging,
    /// Supports package-defined configuration preservation rules.
    ConfigPreservation,
    /// Supports exclusive file ownership tracking.
    ExclusiveOwnership,
    /// Supports package holds/pinning.
    PackageHolds,
}

/// Capability set advertised by a [`PackageBackend`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BackendCapabilities(Vec<BackendCapability>);

impl BackendCapabilities {
    /// Construct a capability set from a slice of capabilities.
    #[must_use]
    pub fn from_slice(caps: &[BackendCapability]) -> Self {
        Self(caps.to_vec())
    }

    /// Returns `true` if `cap` is supported by this backend.
    #[must_use]
    pub fn supports(&self, cap: BackendCapability) -> bool {
        self.0.contains(&cap)
    }
}

/// Capability-based package installation backend interface.
pub trait PackageBackend {
    /// Stable backend identifier (for example `"dpk-isolated"`).
    fn id(&self) -> &'static str;

    /// Declare supported capabilities.
    fn capabilities(&self) -> BackendCapabilities;

    /// Install a package payload.
    ///
    /// # Errors
    /// Returns a typed [`crate::error::EngineError`] on failure.
    fn install(&mut self, payload: &PackagePayload) -> Result<TransactionSummary>;

    /// Upgrade an installed package payload.
    ///
    /// # Errors
    /// Returns a typed [`crate::error::EngineError`] on failure.
    fn upgrade(
        &mut self,
        payload: &PackagePayload,
        downgrade_allowed: bool,
    ) -> Result<TransactionSummary>;

    /// Remove an installed package by ID.
    ///
    /// # Errors
    /// Returns a typed [`crate::error::EngineError`] on failure.
    fn remove(&mut self, package_id: &str) -> Result<TransactionSummary>;
}

/// Default `libdepot` backend operating on an isolated directory with SQLite state.
pub struct IsolatedDpkBackend<'a> {
    tx: &'a mut TransactionManager,
}

impl<'a> IsolatedDpkBackend<'a> {
    /// Wrap a [`TransactionManager`] as the default isolated `.dpk` backend.
    #[must_use]
    pub fn new(tx: &'a mut TransactionManager) -> Self {
        Self { tx }
    }
}

impl PackageBackend for IsolatedDpkBackend<'_> {
    fn id(&self) -> &'static str {
        "dpk-isolated"
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities::from_slice(&[
            BackendCapability::AtomicStaging,
            BackendCapability::ConfigPreservation,
            BackendCapability::ExclusiveOwnership,
            BackendCapability::PackageHolds,
        ])
    }

    fn install(&mut self, payload: &PackagePayload) -> Result<TransactionSummary> {
        self.tx.install(payload)
    }

    fn upgrade(
        &mut self,
        payload: &PackagePayload,
        downgrade_allowed: bool,
    ) -> Result<TransactionSummary> {
        self.tx
            .upgrade_with_options(payload, None, downgrade_allowed)
    }

    fn remove(&mut self, package_id: &str) -> Result<TransactionSummary> {
        self.tx.remove(package_id, None)
    }
}
