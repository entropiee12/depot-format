// SPDX-License-Identifier: Apache-2.0

use std::io::Cursor;

use depot_format::digest::{
    sha256_bytes, sha256_file, sha256_reader, verify_sha256, verify_sha256_reader,
};
use depot_format::Error;

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

#[test]
fn hashes_empty_and_known_bytes() {
    assert_eq!(sha256_bytes(b""), EMPTY_SHA256);
    assert_eq!(
        sha256_bytes(b"hello"),
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
}

#[test]
fn hashes_reader_and_file() {
    assert_eq!(sha256_reader(Cursor::new(b"")).unwrap(), EMPTY_SHA256);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sample.bin");
    std::fs::write(&path, b"hello").unwrap();
    assert_eq!(sha256_file(&path).unwrap(), sha256_bytes(b"hello"));
}

#[test]
fn verify_accepts_case_insensitive_and_rejects_mismatch_or_bad_hex() {
    verify_sha256(b"", &EMPTY_SHA256.to_ascii_uppercase()).unwrap();
    verify_sha256_reader(Cursor::new(b""), EMPTY_SHA256).unwrap();

    let err = verify_sha256(b"tampered", EMPTY_SHA256).unwrap_err();
    assert!(matches!(err, Error::DigestMismatch { .. }));

    let bad = verify_sha256(b"", "not-a-digest").unwrap_err();
    assert!(matches!(bad, Error::InvalidDigest(_)));
}
