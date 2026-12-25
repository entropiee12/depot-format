// SPDX-License-Identifier: Apache-2.0

//! Safe, deterministic creation, inspection, validation, and extraction of `.dpk`
//! archives (PAX TAR compressed with Zstandard).

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use crate::digest::sha256_file;
use crate::error::{Error, Result};
use crate::manifest::Manifest;

/// Standard file extension for Depot packages (without leading dot).
pub const DPK_EXTENSION: &str = "dpk";

/// Required manifest file name at the root of every `.dpk` archive.
pub const MANIFEST_FILE_NAME: &str = "depot.toml";

/// Default maximum size of `depot.toml` read from an archive (1 MiB).
pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

/// Default Zstandard compression level used by archive builders.
pub const DEFAULT_ZSTD_LEVEL: i32 = 3;

/// Resource limits enforced while inspecting or extracting a `.dpk` archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum number of TAR entries allowed in the archive.
    pub max_entries: usize,
    /// Maximum sum of logical uncompressed entry sizes in bytes.
    pub max_total_uncompressed: u64,
    /// Maximum uncompressed size of any single file entry in bytes.
    pub max_entry_uncompressed: u64,
    /// Maximum size of `depot.toml` in bytes.
    pub max_manifest_bytes: u64,
    /// Hard streaming cap on total bytes emitted by the Zstandard decoder
    /// (protects against decompression bombs and padded/corrupt streams).
    pub max_decompressed_stream_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            max_total_uncompressed: 2 * 1024 * 1024 * 1024,
            max_entry_uncompressed: 512 * 1024 * 1024,
            max_manifest_bytes: MAX_MANIFEST_BYTES,
            max_decompressed_stream_bytes: 2 * 1024 * 1024 * 1024 + 64 * 1024 * 1024,
        }
    }
}

/// Kind of entry permitted inside a `.dpk` archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
}

/// Metadata describing a validated archive entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryInfo {
    pub path: String,
    pub size: u64,
    pub mode: u32,
    pub kind: EntryKind,
}

/// Summary returned after inspecting or extracting a valid `.dpk` archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveInspection {
    pub manifest: Manifest,
    pub entries: Vec<EntryInfo>,
    pub total_uncompressed_bytes: u64,
}

/// An in-memory entry for deterministic programmatic `.dpk` archive creation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveEntry {
    pub path: String,
    pub data: Vec<u8>,
    pub mode: u32,
    pub is_dir: bool,
}

impl ArchiveEntry {
    /// Create a regular file entry with normalized permissions (`0o644` or `0o755`).
    #[must_use]
    pub fn file(path: impl Into<String>, data: Vec<u8>, executable: bool) -> Self {
        Self {
            path: path.into(),
            data,
            mode: if executable { 0o755 } else { 0o644 },
            is_dir: false,
        }
    }

    /// Create a directory entry with mode `0o755`.
    #[must_use]
    pub fn directory(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            data: Vec::new(),
            mode: 0o755,
            is_dir: true,
        }
    }
}

/// A reader wrapper that enforces a hard upper bound on bytes read.
struct LimitedReader<R> {
    inner: R,
    remaining: u64,
}

impl<R: Read> LimitedReader<R> {
    const fn new(inner: R, max_bytes: u64) -> Self {
        Self {
            inner,
            remaining: max_bytes,
        }
    }
}

impl<R: Read> Read for LimitedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let max_read = usize::try_from(self.remaining).unwrap_or(usize::MAX);
        // Attempt to read at most remaining + 1 so we detect overflow without discarding data.
        let limit = if max_read < buf.len() {
            max_read.saturating_add(1)
        } else {
            buf.len()
        };
        let n = self.inner.read(&mut buf[..limit])?;
        let n_u64 = n as u64;
        if n_u64 > self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decompressed stream exceeded limit",
            ));
        }
        self.remaining -= n_u64;
        Ok(n)
    }
}

fn map_archive_io_err(err: io::Error) -> Error {
    if err.kind() == io::ErrorKind::InvalidData
        && err
            .to_string()
            .contains("decompressed stream exceeded limit")
    {
        Error::LimitExceeded("decompressed stream exceeded limit")
    } else {
        Error::Io(err)
    }
}

/// Validate and normalize a relative archive or manifest path.
///
/// Rejects:
/// - empty paths or standalone `.`
/// - absolute paths (leading `/` or `\`)
/// - backslashes (`\`)
/// - parent traversal (`..`) and non-normal components
/// - ASCII control characters (`< 0x20`) or DEL (`0x7f`)
///
/// # Errors
/// Returns [`Error::Archive`] if the path is unsafe or invalid.
pub fn validate_and_normalize_path(raw: &str) -> Result<String> {
    if raw.is_empty() {
        return Err(Error::Archive("empty entry path".into()));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(Error::Archive(format!("absolute path entry: {raw}")));
    }
    if raw.contains('\\') {
        return Err(Error::Archive(format!("backslash in entry path: {raw}")));
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::Archive(format!(
            "control character in path: {raw:?}"
        )));
    }

    let mut normalized = Vec::new();
    for part in Path::new(raw).components() {
        match part {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| Error::Archive("non-utf8 entry path".into()))?;
                normalized.push(s);
            }
            Component::CurDir => {}
            _ => return Err(Error::Archive(format!("unsafe path component in: {raw}"))),
        }
    }

    if normalized.is_empty() {
        return Err(Error::Archive(format!(
            "path resolves to empty root: {raw}"
        )));
    }
    Ok(normalized.join("/"))
}

fn validate_path(raw: &Path) -> Result<String> {
    let s = raw
        .to_str()
        .ok_or_else(|| Error::Archive("non-utf8 entry path".into()))?;
    validate_and_normalize_path(s)
}

fn validate_entry_mode(mode: u32, kind: EntryKind, path: &str) -> Result<u32> {
    let perm = mode & 0o7777;
    if perm & 0o7000 != 0 {
        return Err(Error::Archive(format!(
            "forbidden special permission bits ({perm:#o}) on: {path}"
        )));
    }
    if perm & 0o002 != 0 {
        return Err(Error::Archive(format!(
            "world-writable permissions ({perm:#o}) forbidden on: {path}"
        )));
    }
    match kind {
        EntryKind::File => {
            if perm & 0o400 == 0 {
                return Err(Error::Archive(format!(
                    "file entry is not owner-readable ({perm:#o}): {path}"
                )));
            }
        }
        EntryKind::Directory => {
            if perm & 0o700 != 0o700 {
                return Err(Error::Archive(format!(
                    "directory entry lacks owner rwx ({perm:#o}): {path}"
                )));
            }
        }
    }
    Ok(perm)
}

fn validate_header_kind(header: &tar::Header) -> Result<EntryKind> {
    let entry_type = header.entry_type();
    if entry_type.is_file() {
        Ok(EntryKind::File)
    } else if entry_type.is_dir() {
        Ok(EntryKind::Directory)
    } else {
        Err(Error::Archive(format!(
            "unsupported entry type {:?} in {:?}",
            entry_type,
            header.path()
        )))
    }
}

fn make_decoder<R: Read>(reader: R, limits: Limits) -> Result<LimitedReader<impl Read>> {
    let decoder = zstd::stream::read::Decoder::new(reader)?;
    Ok(LimitedReader::new(
        decoder,
        limits.max_decompressed_stream_bytes,
    ))
}

fn drain_entry_checked<R: Read>(entry: &mut R, declared_size: u64, limits: Limits) -> Result<u64> {
    let mut read_total: u64 = 0;
    let mut buf = [0u8; 8192];
    loop {
        let n = entry.read(&mut buf).map_err(map_archive_io_err)?;
        if n == 0 {
            break;
        }
        read_total = read_total
            .checked_add(n as u64)
            .ok_or(Error::LimitExceeded("entry size overflow"))?;
        if read_total > limits.max_entry_uncompressed {
            return Err(Error::LimitExceeded("entry too large"));
        }
    }
    if read_total != declared_size {
        return Err(Error::Archive(format!(
            "entry size mismatch: header declared {declared_size}, read {read_total}"
        )));
    }
    Ok(read_total)
}

/// Scan a `.dpk` archive and return its validated entries, enforcing all
/// hostile-archive checks and streaming decompression limits.
///
/// # Errors
/// Returns an error on malformed archives, unsafe paths, forbidden entry types,
/// disallowed permissions, duplicate entries, or limit breaches.
pub fn inspect<R: Read>(reader: R, limits: Limits) -> Result<Vec<EntryInfo>> {
    let decoder = make_decoder(reader, limits)?;
    let mut archive = tar::Archive::new(decoder);
    let mut out = Vec::new();
    let mut total: u64 = 0;
    let mut seen = HashSet::new();

    for entry in archive.entries().map_err(map_archive_io_err)? {
        let mut entry = entry.map_err(map_archive_io_err)?;
        if out.len() >= limits.max_entries {
            return Err(Error::LimitExceeded("too many entries"));
        }
        let kind = validate_header_kind(entry.header())?;
        let path = validate_path(&entry.path().map_err(|e| Error::Archive(e.to_string()))?)?;
        if !seen.insert(path.clone()) {
            return Err(Error::Archive(format!("duplicate entry: {path}")));
        }
        let mode = validate_entry_mode(entry.header().mode()?, kind, &path)?;
        let size = entry.header().size()?;
        if kind == EntryKind::Directory && size != 0 {
            return Err(Error::Archive(format!(
                "directory entry has non-zero size: {path}"
            )));
        }
        if size > limits.max_entry_uncompressed {
            return Err(Error::LimitExceeded("entry too large"));
        }
        total = total
            .checked_add(size)
            .ok_or(Error::LimitExceeded("total size overflow"))?;
        if total > limits.max_total_uncompressed {
            return Err(Error::LimitExceeded("archive too large"));
        }
        if kind == EntryKind::File {
            drain_entry_checked(&mut entry, size, limits)?;
        }
        out.push(EntryInfo {
            path,
            size,
            mode,
            kind,
        });
    }
    Ok(out)
}

/// Inspect a `.dpk` archive, enforce all security limits, and parse its
/// `depot.toml` manifest.
///
/// # Errors
/// Returns an error if the archive is invalid, `depot.toml` is missing or
/// malformed, or any limit is exceeded.
pub fn inspect_and_read_manifest<R: Read>(reader: R, limits: Limits) -> Result<ArchiveInspection> {
    let decoder = make_decoder(reader, limits)?;
    let mut archive = tar::Archive::new(decoder);
    let mut entries = Vec::new();
    let mut total: u64 = 0;
    let mut seen = HashSet::new();
    let mut manifest_bytes: Option<Vec<u8>> = None;

    for entry in archive.entries().map_err(map_archive_io_err)? {
        let mut entry = entry.map_err(map_archive_io_err)?;
        if entries.len() >= limits.max_entries {
            return Err(Error::LimitExceeded("too many entries"));
        }
        let kind = validate_header_kind(entry.header())?;
        let path = validate_path(&entry.path().map_err(|e| Error::Archive(e.to_string()))?)?;
        if !seen.insert(path.clone()) {
            return Err(Error::Archive(format!("duplicate entry: {path}")));
        }
        let mode = validate_entry_mode(entry.header().mode()?, kind, &path)?;
        let size = entry.header().size()?;
        if kind == EntryKind::Directory && size != 0 {
            return Err(Error::Archive(format!(
                "directory entry has non-zero size: {path}"
            )));
        }
        if size > limits.max_entry_uncompressed {
            return Err(Error::LimitExceeded("entry too large"));
        }
        total = total
            .checked_add(size)
            .ok_or(Error::LimitExceeded("total size overflow"))?;
        if total > limits.max_total_uncompressed {
            return Err(Error::LimitExceeded("archive too large"));
        }

        if path == MANIFEST_FILE_NAME {
            if kind != EntryKind::File {
                return Err(Error::Archive("depot.toml must be a regular file".into()));
            }
            if size > limits.max_manifest_bytes {
                return Err(Error::LimitExceeded("manifest too large"));
            }
            let capacity =
                usize::try_from(size).map_err(|_| Error::LimitExceeded("manifest too large"))?;
            let mut buf = Vec::with_capacity(capacity);
            let read_n = entry
                .by_ref()
                .take(limits.max_manifest_bytes.saturating_add(1))
                .read_to_end(&mut buf)
                .map_err(map_archive_io_err)?;
            if read_n as u64 > limits.max_manifest_bytes {
                return Err(Error::LimitExceeded("manifest too large"));
            }
            manifest_bytes = Some(buf);
        } else if kind == EntryKind::File {
            drain_entry_checked(&mut entry, size, limits)?;
        }

        entries.push(EntryInfo {
            path,
            size,
            mode,
            kind,
        });
    }

    let raw = manifest_bytes.ok_or_else(|| Error::Archive("missing depot.toml".into()))?;
    let manifest = Manifest::parse_bytes(&raw)?;
    Ok(ArchiveInspection {
        manifest,
        entries,
        total_uncompressed_bytes: total,
    })
}

/// Extract and return the raw bytes of `depot.toml` from a `.dpk` archive.
///
/// # Errors
/// Returns an error if the archive is malformed, the manifest is missing,
/// unsafe, or exceeds [`MAX_MANIFEST_BYTES`].
pub fn read_manifest_bytes<R: Read>(reader: R) -> Result<Vec<u8>> {
    let limits = Limits::default();
    let decoder = make_decoder(reader, limits)?;
    let mut archive = tar::Archive::new(decoder);
    for entry in archive.entries().map_err(map_archive_io_err)? {
        let entry = entry.map_err(map_archive_io_err)?;
        let kind = validate_header_kind(entry.header())?;
        let path = validate_path(&entry.path().map_err(|e| Error::Archive(e.to_string()))?)?;
        if path == MANIFEST_FILE_NAME {
            if kind != EntryKind::File {
                return Err(Error::Archive("depot.toml must be a regular file".into()));
            }
            let size = entry.header().size()?;
            if size > limits.max_manifest_bytes {
                return Err(Error::LimitExceeded("manifest too large"));
            }
            let capacity =
                usize::try_from(size).map_err(|_| Error::LimitExceeded("manifest too large"))?;
            let mut buf = Vec::with_capacity(capacity);
            let read_n = entry
                .take(limits.max_manifest_bytes.saturating_add(1))
                .read_to_end(&mut buf)
                .map_err(map_archive_io_err)?;
            if read_n as u64 > limits.max_manifest_bytes {
                return Err(Error::LimitExceeded("manifest too large"));
            }
            return Ok(buf);
        }
    }
    Err(Error::Archive("missing depot.toml".into()))
}

/// Read, parse, and validate `depot.toml` from a `.dpk` archive.
///
/// # Errors
/// Returns an error if reading, UTF-8 decoding, TOML parsing, or validation fails.
pub fn read_manifest<R: Read>(reader: R) -> Result<Manifest> {
    let bytes = read_manifest_bytes(reader)?;
    Manifest::parse_bytes(&bytes)
}

/// Validate a `.dpk` file on disk using the provided limits.
///
/// # Errors
/// Returns an error if opening the file fails or archive/manifest validation fails.
pub fn validate_dpk_file(path: &Path, limits: Limits) -> Result<ArchiveInspection> {
    let file = File::open(path)?;
    inspect_and_read_manifest(BufReader::new(file), limits)
}

/// Safely extract a `.dpk` archive into `dest_dir`, enforcing all hostile-archive
/// checks, permissions rules, and streaming decompression limits.
///
/// `dest_dir` is created if it does not already exist. Every extracted entry is
/// guaranteed to remain inside `dest_dir`.
///
/// # Errors
/// Returns an error on malformed archives, unsafe paths, symlinks/devices,
/// duplicates, missing/invalid `depot.toml`, permission violations, or limit breaches.
pub fn extract_to_dir<R: Read>(
    reader: R,
    dest_dir: &Path,
    limits: Limits,
) -> Result<ArchiveInspection> {
    fs::create_dir_all(dest_dir)?;
    let canonical_root = fs::canonicalize(dest_dir)?;

    let decoder = make_decoder(reader, limits)?;
    let mut archive = tar::Archive::new(decoder);
    let mut entries = Vec::new();
    let mut total: u64 = 0;
    let mut seen = HashSet::new();
    let mut manifest_bytes: Option<Vec<u8>> = None;

    for entry in archive.entries().map_err(map_archive_io_err)? {
        let mut entry = entry.map_err(map_archive_io_err)?;
        if entries.len() >= limits.max_entries {
            return Err(Error::LimitExceeded("too many entries"));
        }
        let kind = validate_header_kind(entry.header())?;
        let rel_path = validate_path(&entry.path().map_err(|e| Error::Archive(e.to_string()))?)?;
        if !seen.insert(rel_path.clone()) {
            return Err(Error::Archive(format!("duplicate entry: {rel_path}")));
        }
        let mode = validate_entry_mode(entry.header().mode()?, kind, &rel_path)?;
        let size = entry.header().size()?;
        if kind == EntryKind::Directory && size != 0 {
            return Err(Error::Archive(format!(
                "directory entry has non-zero size: {rel_path}"
            )));
        }
        if size > limits.max_entry_uncompressed {
            return Err(Error::LimitExceeded("entry too large"));
        }
        total = total
            .checked_add(size)
            .ok_or(Error::LimitExceeded("total size overflow"))?;
        if total > limits.max_total_uncompressed {
            return Err(Error::LimitExceeded("archive too large"));
        }

        let target = canonical_root.join(&rel_path);
        match kind {
            EntryKind::Directory => {
                fs::create_dir_all(&target)?;
                ensure_within_root(&canonical_root, &target, &rel_path)?;
                set_mode(&target, mode)?;
            }
            EntryKind::File => {
                let maybe_manifest = extract_file_entry(
                    &mut entry,
                    &canonical_root,
                    &target,
                    &rel_path,
                    size,
                    mode,
                    limits,
                )?;
                if let Some(m) = maybe_manifest {
                    manifest_bytes = Some(m);
                }
            }
        }

        entries.push(EntryInfo {
            path: rel_path,
            size,
            mode,
            kind,
        });
    }

    let raw = manifest_bytes.ok_or_else(|| Error::Archive("missing depot.toml".into()))?;
    let manifest = Manifest::parse_bytes(&raw)?;
    Ok(ArchiveInspection {
        manifest,
        entries,
        total_uncompressed_bytes: total,
    })
}

fn extract_file_entry<R: Read>(
    entry: &mut R,
    canonical_root: &Path,
    target: &Path,
    rel_path: &str,
    size: u64,
    mode: u32,
    limits: Limits,
) -> Result<Option<Vec<u8>>> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
        ensure_within_root(canonical_root, parent, rel_path)?;
    }
    if target.exists() {
        return Err(Error::Archive(format!(
            "refusing to overwrite existing path: {rel_path}"
        )));
    }
    let capture_manifest = rel_path == MANIFEST_FILE_NAME;
    if capture_manifest && size > limits.max_manifest_bytes {
        return Err(Error::LimitExceeded("manifest too large"));
    }
    let mut out_file = File::create_new(target)?;
    let mut written: u64 = 0;
    let mut buf = [0u8; 8192];
    let mut m_buf = if capture_manifest {
        Vec::with_capacity(usize::try_from(size).unwrap_or(0))
    } else {
        Vec::new()
    };
    loop {
        let n = entry.read(&mut buf).map_err(map_archive_io_err)?;
        if n == 0 {
            break;
        }
        written = written
            .checked_add(n as u64)
            .ok_or(Error::LimitExceeded("entry size overflow"))?;
        if written > limits.max_entry_uncompressed {
            return Err(Error::LimitExceeded("entry too large"));
        }
        out_file.write_all(&buf[..n])?;
        if capture_manifest {
            if written > limits.max_manifest_bytes {
                return Err(Error::LimitExceeded("manifest too large"));
            }
            m_buf.extend_from_slice(&buf[..n]);
        }
    }
    if written != size {
        return Err(Error::Archive(format!(
            "entry size mismatch for {rel_path}: header declared {size}, read {written}"
        )));
    }
    out_file.flush()?;
    drop(out_file);
    set_mode(target, mode)?;
    Ok(if capture_manifest { Some(m_buf) } else { None })
}

fn ensure_within_root(canonical_root: &Path, candidate: &Path, rel_path: &str) -> Result<()> {
    let canonical = fs::canonicalize(candidate)?;
    if !canonical.starts_with(canonical_root) {
        return Err(Error::Archive(format!(
            "extracted path escaped target directory: {rel_path}"
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<()> {
    let perms = fs::Permissions::from_mode(mode & 0o777);
    fs::set_permissions(path, perms)?;
    Ok(())
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}

/// Build a deterministic `.dpk` archive from in-memory entries and write it to `writer`.
///
/// Entries are sorted by normalized path, normalized to `uid=0`, `gid=0`, `mtime=0`,
/// and compressed with Zstandard. Requires a valid `depot.toml` entry at archive root.
///
/// # Errors
/// Returns an error if entries contain unsafe/duplicate paths, invalid modes,
/// missing or invalid `depot.toml`, or I/O/compression failures.
pub fn build_from_entries<W: Write>(
    entries: &[ArchiveEntry],
    writer: W,
    compression_level: i32,
) -> Result<()> {
    let mut sorted: BTreeMap<String, &ArchiveEntry> = BTreeMap::new();
    for entry in entries {
        let path = validate_and_normalize_path(&entry.path)?;
        let kind = if entry.is_dir {
            EntryKind::Directory
        } else {
            EntryKind::File
        };
        validate_entry_mode(entry.mode, kind, &path)?;
        if entry.is_dir && !entry.data.is_empty() {
            return Err(Error::Archive(format!(
                "directory entry cannot have data: {path}"
            )));
        }
        if sorted.insert(path.clone(), entry).is_some() {
            return Err(Error::Archive(format!("duplicate entry: {path}")));
        }
    }

    let manifest_entry = sorted
        .get(MANIFEST_FILE_NAME)
        .ok_or_else(|| Error::Archive("missing depot.toml".into()))?;
    if manifest_entry.is_dir {
        return Err(Error::Archive("depot.toml must be a regular file".into()));
    }
    Manifest::parse_bytes(&manifest_entry.data)?;

    let mut encoder = zstd::stream::write::Encoder::new(writer, compression_level)?;
    {
        let mut builder = tar::Builder::new(&mut encoder);
        builder.mode(tar::HeaderMode::Deterministic);
        for (path, entry) in sorted {
            let mut header = tar::Header::new_ustar();
            if entry.is_dir {
                header.set_entry_type(tar::EntryType::Directory);
                header.set_size(0);
                header.set_mode(0o755);
            } else {
                header.set_entry_type(tar::EntryType::Regular);
                header.set_size(entry.data.len() as u64);
                let normalized_mode = if entry.mode & 0o111 != 0 {
                    0o755
                } else {
                    0o644
                };
                header.set_mode(normalized_mode);
            }
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            header.set_username("")?;
            header.set_groupname("")?;
            header.set_cksum();

            if entry.is_dir {
                builder.append_data(&mut header, &path, io::empty())?;
            } else {
                builder.append_data(&mut header, &path, entry.data.as_slice())?;
            }
        }
        builder.finish()?;
    }
    encoder.finish()?;
    Ok(())
}

/// Build a deterministic `.dpk` archive from a source directory and write it to `writer`.
///
/// Refuses symlinks, special files, missing or invalid `depot.toml`, and unsafe paths.
///
/// # Errors
/// Returns an error if scanning `src_dir`, validating `depot.toml`, or writing
/// the archive fails.
pub fn build_from_dir_to_writer<W: Write>(
    src_dir: &Path,
    writer: W,
    compression_level: i32,
) -> Result<()> {
    let mut collected = Vec::new();
    collect_dir_entries(src_dir, src_dir, &mut collected)?;
    build_from_entries(&collected, writer, compression_level)
}

/// Build a deterministic `.dpk` archive from `src_dir`, write it to `dest_dpk`,
/// and return its lowercase hex SHA-256 digest.
///
/// # Errors
/// Returns an error if building, writing, or hashing the `.dpk` fails.
pub fn build_from_dir(src_dir: &Path, dest_dpk: &Path, compression_level: i32) -> Result<String> {
    if let Some(parent) = dest_dpk.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let file = File::create(dest_dpk)?;
    let mut writer = BufWriter::new(file);
    build_from_dir_to_writer(src_dir, &mut writer, compression_level)?;
    writer.flush()?;
    drop(writer);
    sha256_file(dest_dpk)
}

fn collect_dir_entries(root: &Path, current: &Path, out: &mut Vec<ArchiveEntry>) -> Result<()> {
    let mut children: Vec<PathBuf> = fs::read_dir(current)?
        .map(|res| res.map(|e| e.path()))
        .collect::<io::Result<Vec<_>>>()?;
    children.sort();

    for path in children {
        let meta = fs::symlink_metadata(&path)?;
        let file_type = meta.file_type();
        let rel = path
            .strip_prefix(root)
            .map_err(|e| Error::Archive(e.to_string()))?;
        let rel_str = validate_path(rel)?;

        if file_type.is_symlink() {
            return Err(Error::Archive(format!(
                "symlink forbidden in package source: {rel_str}"
            )));
        }
        if file_type.is_dir() {
            out.push(ArchiveEntry::directory(rel_str));
            collect_dir_entries(root, &path, out)?;
        } else if file_type.is_file() {
            let data = fs::read(&path)?;
            let executable = is_executable(&meta);
            out.push(ArchiveEntry::file(rel_str, data, executable));
        } else {
            return Err(Error::Archive(format!(
                "unsupported special file in package source: {rel_str}"
            )));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn is_executable(meta: &fs::Metadata) -> bool {
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_executable(_meta: &fs::Metadata) -> bool {
    false
}
