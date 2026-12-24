//! Manifest model. This schema is a DRAFT and mirrors depot-spec; it is not final.

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub schema: u32,
    pub package: Package,
    #[serde(default)]
    pub compatibility: Compatibility,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Package {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    #[serde(default)]
    pub license: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Compatibility {
    pub android_min: Option<u32>,
    #[serde(default)]
    pub architectures: Vec<String>,
    #[serde(default)]
    pub root_required: bool,
}

impl Manifest {
    /// Parse and validate a manifest from TOML text.
    ///
    /// # Errors
    /// Returns an error if the TOML is malformed or a field fails validation.
    pub fn parse(input: &str) -> Result<Self> {
        let manifest: Manifest =
            toml::from_str(input).map_err(|e| Error::ManifestParse(e.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    fn validate(&self) -> Result<()> {
        if self.schema != 1 {
            return Err(Error::ManifestValidation(format!(
                "unsupported schema {}",
                self.schema
            )));
        }
        let id = &self.package.id;
        let ok = id.len() >= 3
            && id.len() <= 255
            && id.contains('.')
            && id.chars().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-' || c == '_'
            });
        if !ok {
            return Err(Error::ManifestValidation(format!(
                "invalid package id: {id}"
            )));
        }
        if self.package.name.trim().is_empty() {
            return Err(Error::ManifestValidation("package name is empty".into()));
        }
        if self.package.version.trim().is_empty() {
            return Err(Error::ManifestValidation("package version is empty".into()));
        }
        Ok(())
    }
}
