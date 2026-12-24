//! Safe archive inspection for `.dpk` (zstd-compressed POSIX tar).
//!
//! Only inspection is implemented. Extraction is deliberately not provided yet:
//! writing files from untrusted archives requires a reviewed design.

use std::io::Read;

use crate::error::{Error, Result};

/// Limits applied while scanning an archive.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_entries: usize,
    pub max_total_uncompressed: u64,
    pub max_entry_uncompressed: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            max_total_uncompressed: 2 * 1024 * 1024 * 1024,
            max_entry_uncompressed: 512 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryInfo {
    pub path: String,
    pub size: u64,
}

/// Validate a path from an archive entry. Absolute paths, parent components,
/// and non-UTF8-ish control characters are rejected.
fn validate_path(raw: &std::path::Path) -> Result<String> {
    let s = raw
        .to_str()
        .ok_or_else(|| Error::Archive("non-utf8 entry path".into()))?;
    if s.starts_with('/') || s.starts_with('\\') {
        return Err(Error::Archive(format!("absolute path entry: {s}")));
    }
    for part in std::path::Path::new(s).components() {
        match part {
            std::path::Component::Normal(_) | std::path::Component::CurDir => {}
            _ => return Err(Error::Archive(format!("unsafe path component in: {s}"))),
        }
    }
    if s.bytes().any(|b| b < 0x20) {
        return Err(Error::Archive(format!("control character in path: {s:?}")));
    }
    Ok(s.to_string())
}

/// Scan a zstd-compressed tar archive and return its entries, enforcing limits.
///
/// # Errors
/// Returns an error on malformed archives, unsafe paths, duplicates or limit breaches.
pub fn inspect<R: Read>(reader: R, limits: Limits) -> Result<Vec<EntryInfo>> {
    let decoder = zstd::stream::read::Decoder::new(reader)?;
    let mut archive = tar::Archive::new(decoder);
    let mut out = Vec::new();
    let mut total: u64 = 0;
    let mut seen = std::collections::HashSet::new();

    for entry in archive.entries()? {
        let entry = entry?;
        if out.len() >= limits.max_entries {
            return Err(Error::LimitExceeded("too many entries"));
        }
        let header = entry.header();
        if !header.entry_type().is_file() && !header.entry_type().is_dir() {
            return Err(Error::Archive(format!(
                "unsupported entry type in {:?}",
                header.path()
            )));
        }
        let path = validate_path(&entry.path().map_err(|e| Error::Archive(e.to_string()))?)?;
        if !seen.insert(path.clone()) {
            return Err(Error::Archive(format!("duplicate entry: {path}")));
        }
        let size = header.size()?;
        if size > limits.max_entry_uncompressed {
            return Err(Error::LimitExceeded("entry too large"));
        }
        total = total
            .checked_add(size)
            .ok_or(Error::LimitExceeded("total size overflow"))?;
        if total > limits.max_total_uncompressed {
            return Err(Error::LimitExceeded("archive too large"));
        }
        out.push(EntryInfo { path, size });
    }
    Ok(out)
}
