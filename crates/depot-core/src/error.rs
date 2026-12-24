use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("manifest parse error: {0}")]
    ManifestParse(String),
    #[error("manifest validation failed: {0}")]
    ManifestValidation(String),
    #[error("archive rejected: {0}")]
    Archive(String),
    #[error("resource limit exceeded: {0}")]
    LimitExceeded(&'static str),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
