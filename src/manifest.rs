// SPDX-License-Identifier: Apache-2.0

//! Manifest (`depot.toml`) model and strict validation.

use std::collections::HashSet;
use std::fmt;

use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};

use crate::archive::validate_and_normalize_path;
use crate::error::{Error, Result};

/// Current supported `depot.toml` schema version.
pub const SCHEMA_VERSION: u32 = 1;

/// Supported target CPU architectures for Depot packages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Architecture {
    #[serde(rename = "arm64", alias = "aarch64")]
    Arm64,
    #[serde(rename = "x86_64")]
    X86_64,
}

impl Architecture {
    /// Canonical string representation used in `depot.toml` and indexes.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.dpk_arch()
    }

    /// Canonical `.dpk` manifest architecture name (`"arm64"` or `"x86_64"`).
    #[must_use]
    pub const fn dpk_arch(self) -> &'static str {
        match self {
            Self::Arm64 => "arm64",
            Self::X86_64 => "x86_64",
        }
    }

    /// Canonical Android NDK/APK ABI name (`"arm64-v8a"` or `"x86_64"`).
    #[must_use]
    pub const fn android_abi(self) -> &'static str {
        match self {
            Self::Arm64 => "arm64-v8a",
            Self::X86_64 => "x86_64",
        }
    }

    /// Canonical Rust Android target triple (`"aarch64-linux-android"` or `"x86_64-linux-android"`).
    #[must_use]
    pub const fn rust_android_target(self) -> &'static str {
        match self {
            Self::Arm64 => "aarch64-linux-android",
            Self::X86_64 => "x86_64-linux-android",
        }
    }

    /// Parse any supported Depot, Android ABI, or Rust Android target identifier.
    #[must_use]
    pub fn from_any_abi(value: &str) -> Option<Self> {
        match value.trim() {
            "arm64" | "aarch64" | "arm64-v8a" | "aarch64-linux-android" => Some(Self::Arm64),
            "x86_64" | "x86_64-linux-android" => Some(Self::X86_64),
            _ => None,
        }
    }
}

impl fmt::Display for Architecture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Top-level `depot.toml` package manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Schema version (must equal [`SCHEMA_VERSION`]).
    pub schema: u32,
    /// Core package identity and metadata.
    pub package: Package,
    /// Target platform and ABI compatibility metadata.
    #[serde(default)]
    pub compatibility: Compatibility,
    /// Runtime dependencies (required and optional).
    #[serde(default)]
    pub dependencies: Vec<Dependency>,
    /// Virtual package IDs provided by this package.
    #[serde(default)]
    pub provides: Vec<String>,
    /// Packages that conflict with this package.
    #[serde(default)]
    pub conflicts: Vec<PackageRelation>,
    /// Packages replaced/superseded by this package.
    #[serde(default)]
    pub replaces: Vec<PackageRelation>,
    /// Package-defined configuration files and preservation policy.
    #[serde(default)]
    pub config_files: Vec<ConfigFile>,
    /// Reserved lifecycle hooks table. Non-empty hook declarations are rejected
    /// because lifecycle hooks are deferred in schema v1.
    #[serde(default)]
    pub hooks: Option<Hooks>,
}

/// Core package identity and descriptive metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    /// Reverse-DNS package identifier (lowercase ASCII, digits, `.`, `-`, `_`).
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Strict `SemVer` version string.
    pub version: String,
    /// Short description of the package.
    pub description: String,
    /// SPDX license expression.
    #[serde(default)]
    pub license: Option<String>,
    /// Single primary category for browsing.
    #[serde(default)]
    pub category: Option<String>,
    /// Additional searchable tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Optional project homepage URL.
    #[serde(default)]
    pub homepage: Option<String>,
    /// Optional icon asset (safe relative archive path or `https://` URL).
    #[serde(default)]
    pub icon: Option<String>,
    /// Optional screenshot assets (safe relative archive paths or `https://` URLs).
    #[serde(default)]
    pub screenshots: Vec<String>,
    /// Optional changelog text or relative file path reference.
    #[serde(default)]
    pub changelog: Option<String>,
    /// Optional list of authors or maintainers.
    #[serde(default)]
    pub authors: Vec<String>,
    /// Optional ABI identifier provided by this package (e.g., for shared libraries).
    #[serde(default)]
    pub abi: Option<String>,
}

/// Platform compatibility constraints.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Compatibility {
    /// Minimum Android API level.
    #[serde(default)]
    pub android_min: Option<u32>,
    /// Supported CPU architectures (`arm64`, `x86_64`).
    #[serde(default)]
    pub architectures: Vec<Architecture>,
    /// Whether the package requires elevated privileges.
    #[serde(default)]
    pub root_required: bool,
    /// Optional ABI compatibility constraint required at runtime.
    #[serde(default)]
    pub abi_version: Option<String>,
}

/// A declared package dependency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    /// Reverse-DNS ID of the required or optional package.
    pub id: String,
    /// Optional `SemVer` version requirement (e.g., `">=1.0.0, <2.0.0"` or `"^1.2"`).
    #[serde(default)]
    pub version: Option<String>,
    /// Whether this dependency is optional (nonessential). Defaults to `false`.
    #[serde(default)]
    pub optional: bool,
    /// Optional ABI compatibility constraint for this dependency.
    #[serde(default)]
    pub abi: Option<String>,
    /// Optional explanation shown to users (typically for optional dependencies).
    #[serde(default)]
    pub reason: Option<String>,
}

/// A declared conflict or replacement relation against another package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageRelation {
    /// Reverse-DNS ID of the target package or virtual package.
    pub id: String,
    /// Optional `SemVer` version requirement narrowing the relation.
    #[serde(default)]
    pub version: Option<String>,
    /// Optional human-readable explanation.
    #[serde(default)]
    pub reason: Option<String>,
}

/// A package-defined configuration file entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigFile {
    /// Relative normalized path to the configuration file within the package.
    pub path: String,
    /// Whether to preserve user modifications across upgrades. Defaults to `true`.
    #[serde(default = "default_true")]
    pub preserve: bool,
    /// Optional description of the configuration file.
    #[serde(default)]
    pub description: Option<String>,
}

const fn default_true() -> bool {
    true
}

/// Reserved lifecycle hooks section.
///
/// Lifecycle hooks are deferred in schema v1. Declaring any hook script is
/// explicitly rejected during manifest validation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hooks {
    #[serde(default)]
    pub pre_install: Option<String>,
    #[serde(default)]
    pub post_install: Option<String>,
    #[serde(default)]
    pub pre_upgrade: Option<String>,
    #[serde(default)]
    pub post_upgrade: Option<String>,
    #[serde(default)]
    pub pre_remove: Option<String>,
    #[serde(default)]
    pub post_remove: Option<String>,
}

impl Hooks {
    /// Returns `true` if any lifecycle hook field is set.
    #[must_use]
    pub const fn has_any(&self) -> bool {
        self.pre_install.is_some()
            || self.post_install.is_some()
            || self.pre_upgrade.is_some()
            || self.post_upgrade.is_some()
            || self.pre_remove.is_some()
            || self.post_remove.is_some()
    }
}

impl Manifest {
    /// Parse and validate a manifest from TOML text.
    ///
    /// # Errors
    /// Returns an error if the TOML is malformed, contains unsupported hooks,
    /// or fails schema validation.
    pub fn parse(input: &str) -> Result<Self> {
        let manifest: Self =
            toml::from_str(input).map_err(|e| Error::ManifestParse(e.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Parse and validate a manifest from UTF-8 bytes.
    ///
    /// # Errors
    /// Returns an error if the bytes are not valid UTF-8, the TOML is malformed,
    /// or validation fails.
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(bytes)
            .map_err(|e| Error::ManifestParse(format!("manifest is not valid UTF-8: {e}")))?;
        Self::parse(text)
    }

    /// Validate all fields of this manifest.
    ///
    /// # Errors
    /// Returns [`Error::ManifestValidation`] or [`Error::UnsupportedFeature`]
    /// if any invariant is violated.
    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA_VERSION {
            return Err(Error::ManifestValidation(format!(
                "unsupported schema {} (expected {SCHEMA_VERSION})",
                self.schema
            )));
        }

        validate_package_id(&self.package.id)?;

        if self.package.name.trim().is_empty() {
            return Err(Error::ManifestValidation("package name is empty".into()));
        }

        Version::parse(&self.package.version).map_err(|e| {
            Error::ManifestValidation(format!(
                "invalid SemVer version '{}': {e}",
                self.package.version
            ))
        })?;

        self.validate_metadata()?;
        self.validate_dependencies()?;
        self.validate_relations()?;
        self.validate_config_files()?;

        if let Some(hooks) = &self.hooks {
            if hooks.has_any() {
                return Err(Error::UnsupportedFeature(
                    "lifecycle hooks are deferred and unsupported in schema v1".into(),
                ));
            }
        }

        Ok(())
    }

    fn validate_metadata(&self) -> Result<()> {
        if let Some(category) = &self.package.category {
            if category.trim().is_empty() {
                return Err(Error::ManifestValidation(
                    "package category cannot be empty".into(),
                ));
            }
            if category.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(Error::ManifestValidation(
                    "package category contains control characters".into(),
                ));
            }
        }

        let mut seen_tags = HashSet::new();
        for tag in &self.package.tags {
            let trimmed = tag.trim();
            if trimmed.is_empty() {
                return Err(Error::ManifestValidation(
                    "package tag cannot be empty".into(),
                ));
            }
            if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(Error::ManifestValidation(format!(
                    "package tag contains control characters: {tag:?}"
                )));
            }
            if !seen_tags.insert(trimmed.to_ascii_lowercase()) {
                return Err(Error::ManifestValidation(format!(
                    "duplicate package tag: {tag}"
                )));
            }
        }

        if let Some(abi) = &self.package.abi {
            validate_non_empty_token(abi, "package abi")?;
        }
        if let Some(icon) = &self.package.icon {
            validate_asset_ref(icon, "package icon")?;
        }
        let mut seen_screenshots = HashSet::new();
        for shot in &self.package.screenshots {
            let normalized = validate_asset_ref(shot, "package screenshot")?;
            if !seen_screenshots.insert(normalized) {
                return Err(Error::ManifestValidation(format!(
                    "duplicate package screenshot: {shot}"
                )));
            }
        }
        if let Some(changelog) = &self.package.changelog {
            validate_changelog(changelog)?;
        }
        if let Some(abi_version) = &self.compatibility.abi_version {
            validate_non_empty_token(abi_version, "compatibility abi_version")?;
        }

        let mut seen_archs = HashSet::new();
        for arch in &self.compatibility.architectures {
            if !seen_archs.insert(*arch) {
                return Err(Error::ManifestValidation(format!(
                    "duplicate architecture: {arch}"
                )));
            }
        }
        Ok(())
    }

    fn validate_dependencies(&self) -> Result<()> {
        let mut seen_deps = HashSet::new();
        for dep in &self.dependencies {
            validate_package_id(&dep.id)?;
            if dep.id == self.package.id {
                return Err(Error::ManifestValidation(format!(
                    "package cannot depend on itself: {}",
                    dep.id
                )));
            }
            if !seen_deps.insert(dep.id.as_str()) {
                return Err(Error::ManifestValidation(format!(
                    "duplicate dependency: {}",
                    dep.id
                )));
            }
            if let Some(ver_req) = &dep.version {
                VersionReq::parse(ver_req).map_err(|e| {
                    Error::ManifestValidation(format!(
                        "invalid version requirement '{ver_req}' for dependency '{}': {e}",
                        dep.id
                    ))
                })?;
            }
            if let Some(abi) = &dep.abi {
                validate_non_empty_token(abi, "dependency abi")?;
            }
        }
        Ok(())
    }

    fn validate_relations(&self) -> Result<()> {
        let mut seen_provides = HashSet::new();
        for provided in &self.provides {
            validate_package_id(provided)?;
            if provided == &self.package.id {
                return Err(Error::ManifestValidation(format!(
                    "package cannot list itself in provides: {provided}"
                )));
            }
            if !seen_provides.insert(provided.as_str()) {
                return Err(Error::ManifestValidation(format!(
                    "duplicate provides entry: {provided}"
                )));
            }
        }

        validate_relation_list(&self.package.id, &self.conflicts, "conflicts")?;
        validate_relation_list(&self.package.id, &self.replaces, "replaces")?;
        Ok(())
    }

    fn validate_config_files(&self) -> Result<()> {
        let mut seen_configs = HashSet::new();
        for cfg in &self.config_files {
            let normalized = validate_and_normalize_path(&cfg.path).map_err(|e| {
                Error::ManifestValidation(format!("invalid config_files path '{}': {e}", cfg.path))
            })?;
            if normalized.ends_with('/') {
                return Err(Error::ManifestValidation(format!(
                    "config_files path must reference a file, not a directory: {}",
                    cfg.path
                )));
            }
            if !seen_configs.insert(normalized) {
                return Err(Error::ManifestValidation(format!(
                    "duplicate config_files path: {}",
                    cfg.path
                )));
            }
        }
        Ok(())
    }

    /// Return the parsed `SemVer` version for this package.
    ///
    /// # Errors
    /// Returns [`Error::ManifestValidation`] if `package.version` is not valid `SemVer`.
    pub fn parsed_version(&self) -> Result<Version> {
        Version::parse(&self.package.version).map_err(|e| {
            Error::ManifestValidation(format!(
                "invalid SemVer version '{}': {e}",
                self.package.version
            ))
        })
    }

    /// Validate and serialize this manifest to canonical TOML text.
    ///
    /// # Errors
    /// Returns an error if validation or TOML serialization fails.
    pub fn to_toml_string(&self) -> Result<String> {
        self.validate()?;
        toml::to_string_pretty(self).map_err(|e| Error::ManifestParse(e.to_string()))
    }

    /// Canonically sort and deduplicate repeatable manifest fields in place so
    /// authored `depot.toml` files round-trip deterministically.
    ///
    /// Normalizes:
    /// - `package.tags` (trimmed, sorted and deduplicated case-insensitively)
    /// - `compatibility.architectures` (sorted and deduplicated)
    /// - `provides` (sorted and deduplicated)
    /// - `conflicts` and `replaces` (sorted by `(id, version, reason)`, deduplicated by `id`)
    /// - `config_files` (paths normalized when valid, sorted and deduplicated by `path`)
    ///
    /// Does **not** bypass validation; call [`Self::validate`] afterwards to
    /// enforce schema invariants.
    pub fn normalize(&mut self) {
        let mut seen_tags = HashSet::new();
        let mut tags: Vec<String> = self
            .package
            .tags
            .iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        tags.sort_by(|a, b| {
            a.to_ascii_lowercase()
                .cmp(&b.to_ascii_lowercase())
                .then_with(|| a.cmp(b))
        });
        tags.retain(|t| seen_tags.insert(t.to_ascii_lowercase()));
        self.package.tags = tags;

        if let Some(icon) = &self.package.icon {
            let trimmed = icon.trim();
            if trimmed.contains("://") {
                self.package.icon = Some(trimmed.to_string());
            } else if let Ok(norm) = validate_and_normalize_path(trimmed) {
                self.package.icon = Some(norm);
            } else {
                self.package.icon = Some(trimmed.to_string());
            }
        }

        let mut shots: Vec<String> = self
            .package
            .screenshots
            .iter()
            .map(|s| {
                let trimmed = s.trim();
                if trimmed.contains("://") {
                    trimmed.to_string()
                } else {
                    validate_and_normalize_path(trimmed).unwrap_or_else(|_| trimmed.to_string())
                }
            })
            .filter(|s| !s.is_empty())
            .collect();
        shots.sort();
        shots.dedup();
        self.package.screenshots = shots;

        if let Some(changelog) = &self.package.changelog {
            self.package.changelog = Some(changelog.trim().to_string());
        }

        self.compatibility.architectures.sort();
        self.compatibility.architectures.dedup();

        self.provides.sort();
        self.provides.dedup();

        normalize_relations(&mut self.conflicts);
        normalize_relations(&mut self.replaces);

        for cfg in &mut self.config_files {
            if let Ok(norm) = validate_and_normalize_path(&cfg.path) {
                cfg.path = norm;
            }
        }
        self.config_files.sort_by(|a, b| a.path.cmp(&b.path));
        self.config_files.dedup_by(|a, b| a.path == b.path);
    }

    /// Consume this manifest, apply [`Self::normalize`], and return the result.
    #[must_use]
    pub fn normalized(mut self) -> Self {
        self.normalize();
        self
    }
}

fn normalize_relations(relations: &mut Vec<PackageRelation>) {
    relations.sort_by(|a, b| {
        a.id.cmp(&b.id)
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.reason.cmp(&b.reason))
    });
    relations.dedup_by(|a, b| a.id == b.id);
}

/// Validate a reverse-DNS package identifier.
///
/// Rules:
/// - length between 3 and 255 bytes
/// - contains at least one `.`
/// - only lowercase ASCII letters, digits, `.`, `-`, `_`
/// - no leading/trailing `.` and no consecutive `..`
///
/// # Errors
/// Returns [`Error::ManifestValidation`] if the ID is invalid.
pub fn validate_package_id(id: &str) -> Result<()> {
    let valid_chars = id
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-' || c == '_');
    let ok = id.len() >= 3
        && id.len() <= 255
        && id.contains('.')
        && !id.starts_with('.')
        && !id.ends_with('.')
        && !id.contains("..")
        && valid_chars;
    if !ok {
        return Err(Error::ManifestValidation(format!(
            "invalid package id: {id}"
        )));
    }
    Ok(())
}

fn validate_relation_list(self_id: &str, relations: &[PackageRelation], field: &str) -> Result<()> {
    let mut seen = HashSet::new();
    for rel in relations {
        validate_package_id(&rel.id)?;
        if rel.id == self_id {
            return Err(Error::ManifestValidation(format!(
                "package cannot list itself in {field}: {}",
                rel.id
            )));
        }
        if !seen.insert(rel.id.as_str()) {
            return Err(Error::ManifestValidation(format!(
                "duplicate {field} entry: {}",
                rel.id
            )));
        }
        if let Some(ver_req) = &rel.version {
            VersionReq::parse(ver_req).map_err(|e| {
                Error::ManifestValidation(format!(
                    "invalid version requirement '{ver_req}' in {field} for '{}': {e}",
                    rel.id
                ))
            })?;
        }
    }
    Ok(())
}

fn validate_asset_ref(value: &str, field: &str) -> Result<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(Error::ManifestValidation(format!(
            "{field} cannot be empty"
        )));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::ManifestValidation(format!(
            "{field} contains control characters"
        )));
    }
    if let Some(rest) = trimmed.strip_prefix("https://") {
        let host = rest.split('/').next().unwrap_or_default();
        if host.is_empty() || host.chars().any(char::is_whitespace) || trimmed.contains('\\') {
            return Err(Error::ManifestValidation(format!(
                "invalid HTTPS URL in {field}: {trimmed}"
            )));
        }
        return Ok(trimmed.to_string());
    }
    if trimmed.contains("://") {
        return Err(Error::ManifestValidation(format!(
            "only relative paths or https:// URLs are allowed in {field}: {trimmed}"
        )));
    }
    validate_and_normalize_path(trimmed)
        .map_err(|e| Error::ManifestValidation(format!("invalid path in {field}: {e}")))
}

fn validate_changelog(value: &str) -> Result<()> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(Error::ManifestValidation(
            "package changelog cannot be empty".into(),
        ));
    }
    if trimmed
        .bytes()
        .any(|b| (b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t') || b == 0x7f)
    {
        return Err(Error::ManifestValidation(
            "package changelog contains disallowed control characters".into(),
        ));
    }
    Ok(())
}

fn validate_non_empty_token(value: &str, field: &str) -> Result<()> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(Error::ManifestValidation(format!(
            "{field} cannot be empty"
        )));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::ManifestValidation(format!(
            "{field} contains control characters"
        )));
    }
    Ok(())
}
