// SPDX-License-Identifier: Apache-2.0

//! Error types for `depot-format`.

use thiserror::Error;

/// Errors returned by manifest parsing, validation, archive handling, and
/// digest verification.
#[derive(Debug, Error)]
pub enum Error {
    #[error("manifest parse error: {0}")]
    ManifestParse(String),
    #[error("manifest validation failed: {0}")]
    ManifestValidation(String),
    #[error("unsupported feature: {0}")]
    UnsupportedFeature(String),
    #[error("archive rejected: {0}")]
    Archive(String),
    #[error("resource limit exceeded: {0}")]
    LimitExceeded(&'static str),
    #[error("digest mismatch: expected {expected}, got {actual}")]
    DigestMismatch { expected: String, actual: String },
    #[error("invalid digest: {0}")]
    InvalidDigest(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience result alias using [`enum@Error`].
pub type Result<T> = std::result::Result<T, Error>;
