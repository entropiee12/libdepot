// SPDX-License-Identifier: GPL-3.0-or-later

//! Core package-management engine for Depot.
//!
//! Modules:
//! - [`abi`] — shared-library ABI and canonical architecture mapping (`arm64-v8a` / `x86_64`).
//! - [`db`] — SQLite state database with exclusive file ownership, holds, config preferences, and integrity checks.
//! - [`error`] — typed `thiserror` error enum for all engine operations.
//! - [`ffi`] — C/JNI-friendly boundary façade types and high-level `EngineHandle`.
//! - [`repo`] — repository configuration and explicit priority ordering.
//! - [`resolver`] — `PubGrub` dependency resolution with virtual `provides`, `conflicts`, `replaces`, holds, optional deps, and ABI checks.
//! - [`trust`] — TUF repository verification and downloads backed by `tough` (`reqwest` + `rustls`, no OpenSSL).
//! - [`tx`] — isolated filesystem transactions with hold enforcement, config preservation precedence, and rollback recovery.

pub mod abi;
pub mod db;
pub mod error;
pub mod ffi;
pub mod repo;
pub mod resolver;
pub mod trust;
pub mod tx;

pub use error::{EngineError, Result};
