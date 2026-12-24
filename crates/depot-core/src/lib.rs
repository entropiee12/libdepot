//! Core types and validation for Depot packages.
//!
//! This crate is intentionally small. Archive handling lives behind explicit
//! limits; nothing here trusts input bytes.

pub mod archive;
pub mod error;
pub mod manifest;

pub use error::{Error, Result};
pub use manifest::Manifest;
