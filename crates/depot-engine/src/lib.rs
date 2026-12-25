// SPDX-License-Identifier: GPL-3.0-or-later

//! Core package-management engine for Depot.
//!
//! Modules:
//! - [`abi`] — shared-library ABI and architecture compatibility checks.
//! - [`db`] — SQLite state database with exclusive file ownership enforcement.
//! - [`error`] — typed `thiserror` error enum for all engine operations.
//! - [`ffi`] — C/JNI-friendly boundary façade types for frontend integration.
//! - [`repo`] — repository configuration and explicit priority ordering.
//! - [`resolver`] — `PubGrub` dependency resolution with optional deps, conflicts, and ABI checks.
//! - [`trust`] — TUF-compatible metadata verification and SHA-256 download verification.
//! - [`tx`] — isolated filesystem transactions with config preservation and rollback recovery.

pub mod abi;
pub mod db;
pub mod error;
pub mod ffi;
pub mod repo;
pub mod resolver;
pub mod trust;
pub mod tx;

pub use error::{EngineError, Result};
