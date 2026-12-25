// SPDX-License-Identifier: Apache-2.0

//! SHA-256 digest helpers for package integrity verification.

use std::fmt;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;
use std::str::FromStr;

use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

/// A 256-bit SHA-256 digest value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sha256Digest([u8; 32]);

impl Sha256Digest {
    /// Wrap raw digest bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encode the digest as lowercase hexadecimal (64 characters).
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for Sha256Digest {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        if trimmed.len() != 64 {
            return Err(Error::InvalidDigest(format!(
                "expected 64 hex characters, got {}",
                trimmed.len()
            )));
        }
        let mut bytes = [0u8; 32];
        for (i, slot) in bytes.iter_mut().enumerate() {
            let chunk = &trimmed[i * 2..i * 2 + 2];
            *slot = u8::from_str_radix(chunk, 16)
                .map_err(|_| Error::InvalidDigest(format!("invalid hex byte '{chunk}'")))?;
        }
        Ok(Self(bytes))
    }
}

/// Compute the SHA-256 digest of a byte slice.
#[must_use]
pub fn sha256_digest(data: &[u8]) -> Sha256Digest {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let out = hasher.finalize();
    Sha256Digest(out.into())
}

/// Compute the lowercase hex SHA-256 digest of a byte slice.
#[must_use]
pub fn sha256_bytes(data: &[u8]) -> String {
    sha256_digest(data).to_hex()
}

/// Compute the lowercase hex SHA-256 digest of a reader stream.
///
/// # Errors
/// Returns an I/O error if reading fails.
pub fn sha256_reader<R: Read>(mut reader: R) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let out: [u8; 32] = hasher.finalize().into();
    Ok(encode_hex(&out))
}

/// Compute the lowercase hex SHA-256 digest of a file.
///
/// # Errors
/// Returns an I/O error if opening or reading the file fails.
pub fn sha256_file(path: &Path) -> Result<String> {
    let file = File::open(path)?;
    sha256_reader(BufReader::new(file))
}

/// Verify that `data` matches `expected_hex` (case-insensitive hex).
///
/// # Errors
/// Returns [`Error::InvalidDigest`] if `expected_hex` is malformed or
/// [`Error::DigestMismatch`] if the computed digest differs.
pub fn verify_sha256(data: &[u8], expected_hex: &str) -> Result<()> {
    let expected = Sha256Digest::from_str(expected_hex)?;
    let actual = sha256_digest(data);
    if actual != expected {
        return Err(Error::DigestMismatch {
            expected: expected.to_hex(),
            actual: actual.to_hex(),
        });
    }
    Ok(())
}

/// Verify that bytes read from `reader` match `expected_hex` (case-insensitive).
///
/// # Errors
/// Returns [`Error::InvalidDigest`] if `expected_hex` is malformed,
/// [`Error::Io`] if reading fails, or [`Error::DigestMismatch`] if the digest differs.
pub fn verify_sha256_reader<R: Read>(reader: R, expected_hex: &str) -> Result<()> {
    let expected = Sha256Digest::from_str(expected_hex)?;
    let actual_hex = sha256_reader(reader)?;
    if actual_hex != expected.to_hex() {
        return Err(Error::DigestMismatch {
            expected: expected.to_hex(),
            actual: actual_hex,
        });
    }
    Ok(())
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
