// SPDX-License-Identifier: Apache-2.0

//! Shared package-format library for the Depot ecosystem.
//!
//! Provides deterministic creation, inspection, validation, extraction, and
//! integrity hashing for `.dpk` archives (PAX TAR compressed with Zstandard)
//! and `depot.toml` manifests.
//!
//! Archive handling lives behind explicit resource limits and hostile-input
//! checks; untrusted bytes are never trusted without validation.

pub mod archive;
pub mod digest;
pub mod error;
pub mod manifest;

pub use archive::{
    ArchiveEntry, ArchiveInspection, EntryInfo, EntryKind, Limits, DEFAULT_ZSTD_LEVEL,
    DPK_EXTENSION, MANIFEST_FILE_NAME, MAX_MANIFEST_BYTES,
};
pub use digest::Sha256Digest;
pub use error::{Error, Result};
pub use manifest::{
    Architecture, Compatibility, ConfigFile, Dependency, Hooks, Manifest, Package, PackageRelation,
    SCHEMA_VERSION,
};
