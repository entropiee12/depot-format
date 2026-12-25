// SPDX-License-Identifier: Apache-2.0

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use depot_format::archive::{
    build_from_dir, build_from_entries, extract_to_dir, inspect, inspect_and_read_manifest,
    read_manifest, read_manifest_bytes, validate_dpk_file, ArchiveEntry, Limits,
};
use depot_format::digest::verify_sha256;
use depot_format::{Error, DEFAULT_ZSTD_LEVEL};

const VALID_MANIFEST: &[u8] = br#"
schema = 1

[package]
id = "org.example.app"
name = "Example"
version = "1.0.0"
description = "Sample package"
category = "tools"
tags = ["test"]

[compatibility]
architectures = ["arm64"]
"#;

fn raw_header(name: &[u8], size: u64, typeflag: u8, mode: u32) -> [u8; 512] {
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name);
    h[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
    h[108..116].copy_from_slice(b"0000000\0");
    h[116..124].copy_from_slice(b"0000000\0");
    h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    h[136..148].copy_from_slice(b"00000000000\0");
    h[156] = typeflag;
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    for b in &mut h[148..156] {
        *b = b' ';
    }
    let sum: u32 = h.iter().copied().map(u32::from).sum();
    let chk = format!("{sum:06o}\0 ");
    h[148..156].copy_from_slice(chk.as_bytes());
    h
}

fn finish_tar(mut tar_bytes: Vec<u8>) -> Vec<u8> {
    tar_bytes.resize(tar_bytes.len().div_ceil(512) * 512, 0);
    tar_bytes.resize(tar_bytes.len() + 1024, 0);
    zstd::stream::encode_all(&tar_bytes[..], 0).unwrap()
}

fn append_raw_entry(tar_bytes: &mut Vec<u8>, name: &[u8], body: &[u8], typeflag: u8, mode: u32) {
    tar_bytes.extend_from_slice(&raw_header(name, body.len() as u64, typeflag, mode));
    tar_bytes.extend_from_slice(body);
    let pad = (512 - (body.len() % 512)) % 512;
    tar_bytes.resize(tar_bytes.len() + pad, 0);
}

#[test]
fn round_trip_deterministic_build_inspect_extract() {
    let entries_a = vec![
        ArchiveEntry::file("payload/hello.txt", b"hello world\n".to_vec(), false),
        ArchiveEntry::directory("payload"),
        ArchiveEntry::file("depot.toml", VALID_MANIFEST.to_vec(), false),
        ArchiveEntry::file("payload/run.sh", b"#!/bin/sh\necho ok\n".to_vec(), true),
    ];
    let entries_b = vec![
        ArchiveEntry::file("depot.toml", VALID_MANIFEST.to_vec(), false),
        ArchiveEntry::directory("payload"),
        ArchiveEntry::file("payload/hello.txt", b"hello world\n".to_vec(), false),
        ArchiveEntry::file("payload/run.sh", b"#!/bin/sh\necho ok\n".to_vec(), true),
    ];

    let mut dpk_a = Vec::new();
    let mut dpk_b = Vec::new();
    build_from_entries(&entries_a, &mut dpk_a, DEFAULT_ZSTD_LEVEL).unwrap();
    build_from_entries(&entries_b, &mut dpk_b, DEFAULT_ZSTD_LEVEL).unwrap();
    assert_eq!(dpk_a, dpk_b, "builds must be byte-identical");

    let inspection = inspect_and_read_manifest(&dpk_a[..], Limits::default()).unwrap();
    assert_eq!(inspection.manifest.package.id, "org.example.app");
    assert_eq!(inspection.entries.len(), 4);

    let dest = tempfile::tempdir().unwrap();
    let extracted = extract_to_dir(&dpk_a[..], dest.path(), Limits::default()).unwrap();
    assert_eq!(extracted.manifest.package.version, "1.0.0");
    assert_eq!(
        fs::read(dest.path().join("payload/hello.txt")).unwrap(),
        b"hello world\n"
    );
    #[cfg(unix)]
    {
        let mode = fs::metadata(dest.path().join("payload/run.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);
    }
}

#[test]
fn build_from_dir_and_validate_file() {
    let src = tempfile::tempdir().unwrap();
    fs::write(src.path().join("depot.toml"), VALID_MANIFEST).unwrap();
    fs::create_dir_all(src.path().join("payload")).unwrap();
    fs::write(src.path().join("payload/data.bin"), b"\x01\x02\x03").unwrap();

    let out = tempfile::tempdir().unwrap();
    let dpk_path = out.path().join("example.dpk");
    let digest = build_from_dir(src.path(), &dpk_path, DEFAULT_ZSTD_LEVEL).unwrap();

    let raw = fs::read(&dpk_path).unwrap();
    verify_sha256(&raw, &digest).unwrap();

    let info = validate_dpk_file(&dpk_path, Limits::default()).unwrap();
    assert_eq!(info.manifest.package.id, "org.example.app");
}

#[test]
fn rejects_parent_traversal() {
    let mut tar_bytes = Vec::new();
    append_raw_entry(&mut tar_bytes, b"../evil.txt", b"x", b'0', 0o644);
    let compressed = finish_tar(tar_bytes);
    let err = inspect(&compressed[..], Limits::default()).unwrap_err();
    assert!(format!("{err}").contains("unsafe path"), "{err}");
}

#[test]
fn rejects_absolute_path() {
    let mut tar_bytes = Vec::new();
    append_raw_entry(&mut tar_bytes, b"/etc/passwd", b"x", b'0', 0o644);
    let compressed = finish_tar(tar_bytes);
    let err = inspect(&compressed[..], Limits::default()).unwrap_err();
    assert!(format!("{err}").contains("absolute"), "{err}");
}

#[test]
fn rejects_duplicate_normalized_entries() {
    let mut tar_bytes = Vec::new();
    append_raw_entry(&mut tar_bytes, b"foo.txt", b"a", b'0', 0o644);
    append_raw_entry(&mut tar_bytes, b"./foo.txt", b"b", b'0', 0o644);
    let compressed = finish_tar(tar_bytes);
    let err = inspect(&compressed[..], Limits::default()).unwrap_err();
    assert!(format!("{err}").contains("duplicate"), "{err}");
}

#[test]
fn rejects_symlink_and_hardlink_and_fifo() {
    let mut sym = Vec::new();
    append_raw_entry(&mut sym, b"link", b"", b'2', 0o777);
    let err = inspect(&finish_tar(sym)[..], Limits::default()).unwrap_err();
    assert!(format!("{err}").contains("unsupported entry type"), "{err}");

    let mut hard = Vec::new();
    append_raw_entry(&mut hard, b"hlink", b"", b'1', 0o644);
    let err = inspect(&finish_tar(hard)[..], Limits::default()).unwrap_err();
    assert!(format!("{err}").contains("unsupported entry type"), "{err}");

    let mut fifo = Vec::new();
    append_raw_entry(&mut fifo, b"pipe", b"", b'6', 0o644);
    let err = inspect(&finish_tar(fifo)[..], Limits::default()).unwrap_err();
    assert!(format!("{err}").contains("unsupported entry type"), "{err}");
}

#[test]
fn rejects_disallowed_permissions() {
    let mut setuid = Vec::new();
    append_raw_entry(&mut setuid, b"suid", b"x", b'0', 0o4755);
    let err = inspect(&finish_tar(setuid)[..], Limits::default()).unwrap_err();
    assert!(format!("{err}").contains("permission"), "{err}");

    let mut world_write = Vec::new();
    append_raw_entry(&mut world_write, b"ww", b"x", b'0', 0o666);
    let err = inspect(&finish_tar(world_write)[..], Limits::default()).unwrap_err();
    assert!(format!("{err}").contains("world-writable"), "{err}");
}

#[test]
fn enforces_entry_count_and_single_file_size_limits() {
    let mut many = Vec::new();
    for i in 0..5 {
        append_raw_entry(&mut many, format!("f{i}.txt").as_bytes(), b"x", b'0', 0o644);
    }
    let compressed = finish_tar(many);
    let err = inspect(
        &compressed[..],
        Limits {
            max_entries: 3,
            ..Limits::default()
        },
    )
    .unwrap_err();
    assert!(matches!(err, Error::LimitExceeded("too many entries")));

    let mut big = Vec::new();
    append_raw_entry(&mut big, b"big.bin", &[0u8; 2048], b'0', 0o644);
    let compressed_big = finish_tar(big);
    let err = inspect(
        &compressed_big[..],
        Limits {
            max_entry_uncompressed: 1024,
            ..Limits::default()
        },
    )
    .unwrap_err();
    assert!(matches!(err, Error::LimitExceeded("entry too large")));
}

#[test]
fn defends_against_decompression_bomb() {
    // Valid TAR containing a highly compressible 4 MiB zero file compressed
    // down to a few hundred bytes; enforce a tight streaming byte cap while
    // keeping entry/total header limits high so the streaming guard triggers.
    let mut tar_bytes = Vec::new();
    let payload = vec![0u8; 4 * 1024 * 1024];
    append_raw_entry(&mut tar_bytes, b"bomb.bin", &payload, b'0', 0o644);
    let bomb = finish_tar(tar_bytes);
    assert!(bomb.len() < 4096);

    let err = inspect(
        &bomb[..],
        Limits {
            max_entries: 100,
            max_entry_uncompressed: 64 * 1024 * 1024,
            max_total_uncompressed: 64 * 1024 * 1024,
            max_decompressed_stream_bytes: 64 * 1024,
            ..Limits::default()
        },
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            Error::LimitExceeded("decompressed stream exceeded limit")
        ),
        "expected decompressed stream limit error, got {err}"
    );
}

#[test]
fn rejects_corrupt_zstd_and_missing_or_malformed_manifest() {
    assert!(inspect(&b"not valid zstd"[..], Limits::default()).is_err());

    let mut no_manifest = Vec::new();
    append_raw_entry(&mut no_manifest, b"other.txt", b"x", b'0', 0o644);
    let err = read_manifest_bytes(&finish_tar(no_manifest)[..]).unwrap_err();
    assert!(format!("{err}").contains("missing depot.toml"));

    let mut bad_manifest = Vec::new();
    append_raw_entry(&mut bad_manifest, b"depot.toml", b"[[[bad", b'0', 0o644);
    let err = read_manifest(&finish_tar(bad_manifest)[..]).unwrap_err();
    assert!(matches!(err, Error::ManifestParse(_)));
}

#[test]
fn reads_manifest_bytes() {
    let entries = vec![ArchiveEntry::file(
        "depot.toml",
        VALID_MANIFEST.to_vec(),
        false,
    )];
    let mut dpk = Vec::new();
    build_from_entries(&entries, &mut dpk, DEFAULT_ZSTD_LEVEL).unwrap();
    assert_eq!(read_manifest_bytes(&dpk[..]).unwrap(), VALID_MANIFEST);
}

#[test]
fn build_from_dir_is_byte_identical_across_directories() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();

    // Create files in opposite order across two distinct directories.
    fs::create_dir_all(dir_a.path().join("payload")).unwrap();
    fs::write(dir_a.path().join("payload/z.txt"), b"zeta").unwrap();
    fs::write(dir_a.path().join("payload/a.txt"), b"alpha").unwrap();
    fs::write(dir_a.path().join("depot.toml"), VALID_MANIFEST).unwrap();

    fs::write(dir_b.path().join("depot.toml"), VALID_MANIFEST).unwrap();
    fs::create_dir_all(dir_b.path().join("payload")).unwrap();
    fs::write(dir_b.path().join("payload/a.txt"), b"alpha").unwrap();
    fs::write(dir_b.path().join("payload/z.txt"), b"zeta").unwrap();

    let out = tempfile::tempdir().unwrap();
    let dpk_a = out.path().join("a.dpk");
    let dpk_b = out.path().join("b.dpk");
    let hash_a = build_from_dir(dir_a.path(), &dpk_a, DEFAULT_ZSTD_LEVEL).unwrap();
    let hash_b = build_from_dir(dir_b.path(), &dpk_b, DEFAULT_ZSTD_LEVEL).unwrap();

    assert_eq!(hash_a, hash_b);
    assert_eq!(fs::read(&dpk_a).unwrap(), fs::read(&dpk_b).unwrap());
}

#[test]
fn rejects_truncated_zstd_frame() {
    let entries = vec![
        ArchiveEntry::file("depot.toml", VALID_MANIFEST.to_vec(), false),
        ArchiveEntry::file("payload/data.bin", vec![0x42u8; 4096], false),
    ];
    let mut dpk = Vec::new();
    build_from_entries(&entries, &mut dpk, DEFAULT_ZSTD_LEVEL).unwrap();
    let truncated = &dpk[..dpk.len() / 2];

    assert!(inspect(truncated, Limits::default()).is_err());
    assert!(inspect_and_read_manifest(truncated, Limits::default()).is_err());
    let dest = tempfile::tempdir().unwrap();
    assert!(extract_to_dir(truncated, dest.path(), Limits::default()).is_err());
}

#[test]
fn rejects_huge_entry_count() {
    let mut tar_bytes = Vec::new();
    for i in 0..105 {
        append_raw_entry(
            &mut tar_bytes,
            format!("f{i:03}.txt").as_bytes(),
            b"x",
            b'0',
            0o644,
        );
    }
    let compressed = finish_tar(tar_bytes);
    let err = inspect(
        &compressed[..],
        Limits {
            max_entries: 100,
            ..Limits::default()
        },
    )
    .unwrap_err();
    assert!(matches!(err, Error::LimitExceeded("too many entries")));
}

#[test]
fn rejects_char_and_block_device_entries() {
    for typeflag in *b"34" {
        let mut tar_bytes = Vec::new();
        append_raw_entry(&mut tar_bytes, b"dev/null", b"", typeflag, 0o644);
        let compressed = finish_tar(tar_bytes);
        let err = inspect(&compressed[..], Limits::default()).unwrap_err();
        assert!(format!("{err}").contains("unsupported entry type"), "{err}");
    }
}

#[test]
fn rejects_directory_with_nonzero_size() {
    let mut tar_bytes = Vec::new();
    append_raw_entry(&mut tar_bytes, b"dir", b"unexpected", b'5', 0o755);
    let compressed = finish_tar(tar_bytes);
    let err = inspect(&compressed[..], Limits::default()).unwrap_err();
    assert!(format!("{err}").contains("non-zero size"), "{err}");
}

#[test]
fn rejects_tricky_paths_and_accepts_clean_unicode() {
    for bad in [
        "\\evil.txt",
        "dir\\file.txt",
        "bad\x01name",
        "bad\x7fname",
        ".",
        "",
    ] {
        assert!(
            depot_format::archive::validate_and_normalize_path(bad).is_err(),
            "expected path {bad:?} to be rejected"
        );
    }

    let unicode_path = "payload/Ünicode-日本語-ファイル.txt";
    let entries = vec![
        ArchiveEntry::file("depot.toml", VALID_MANIFEST.to_vec(), false),
        ArchiveEntry::file(unicode_path, b"utf8 ok".to_vec(), false),
    ];
    let mut dpk = Vec::new();
    build_from_entries(&entries, &mut dpk, DEFAULT_ZSTD_LEVEL).unwrap();
    let dest = tempfile::tempdir().unwrap();
    let info = extract_to_dir(&dpk[..], dest.path(), Limits::default()).unwrap();
    assert!(info.entries.iter().any(|e| e.path == unicode_path));
    assert_eq!(
        fs::read(dest.path().join(unicode_path)).unwrap(),
        b"utf8 ok"
    );
}

#[test]
fn rejects_oversized_manifest() {
    let mut huge_manifest = VALID_MANIFEST.to_vec();
    huge_manifest.extend_from_slice(b"\n# ");
    huge_manifest.resize(2048, b'a');
    let mut tar_bytes = Vec::new();
    append_raw_entry(&mut tar_bytes, b"depot.toml", &huge_manifest, b'0', 0o644);
    let compressed = finish_tar(tar_bytes);

    let err = inspect_and_read_manifest(
        &compressed[..],
        Limits {
            max_manifest_bytes: 512,
            ..Limits::default()
        },
    )
    .unwrap_err();
    assert!(matches!(err, Error::LimitExceeded("manifest too large")));

    let dest = tempfile::tempdir().unwrap();
    let err = extract_to_dir(
        &compressed[..],
        dest.path(),
        Limits {
            max_manifest_bytes: 512,
            ..Limits::default()
        },
    )
    .unwrap_err();
    assert!(matches!(err, Error::LimitExceeded("manifest too large")));
}

#[test]
fn decompression_bomb_stress_across_inspect_and_extract() {
    // 16 MiB zero-filled TAR entry compresses to a tiny Zstandard stream.
    let mut tar_bytes = Vec::new();
    append_raw_entry(&mut tar_bytes, b"depot.toml", VALID_MANIFEST, b'0', 0o644);
    let payload = vec![0u8; 16 * 1024 * 1024];
    append_raw_entry(&mut tar_bytes, b"payload/zeros.bin", &payload, b'0', 0o644);
    let bomb = finish_tar(tar_bytes);
    assert!(bomb.len() < 16 * 1024, "bomb size {}", bomb.len());

    let limits = Limits {
        max_entries: 100,
        max_entry_uncompressed: 64 * 1024 * 1024,
        max_total_uncompressed: 64 * 1024 * 1024,
        max_decompressed_stream_bytes: 128 * 1024,
        ..Limits::default()
    };

    let err_inspect = inspect_and_read_manifest(&bomb[..], limits).unwrap_err();
    assert!(matches!(
        err_inspect,
        Error::LimitExceeded("decompressed stream exceeded limit")
    ));

    let dest = tempfile::tempdir().unwrap();
    let err_extract = extract_to_dir(&bomb[..], dest.path(), limits).unwrap_err();
    assert!(matches!(
        err_extract,
        Error::LimitExceeded("decompressed stream exceeded limit")
    ));
}
