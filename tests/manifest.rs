// SPDX-License-Identifier: Apache-2.0

use depot_format::{Architecture, Error, Manifest};

#[test]
fn parses_minimal_manifest() {
    let m = Manifest::parse(
        r#"
schema = 1
[package]
id = "org.example.app"
name = "Example"
version = "1.0.0"
description = "d"
"#,
    )
    .unwrap();
    assert_eq!(m.package.id, "org.example.app");
    assert_eq!(m.parsed_version().unwrap().major, 1);
    assert_eq!(m.dependencies, []);
    assert_eq!(m.config_files, []);
}

#[test]
fn parses_full_manifest_and_round_trips() {
    let m = Manifest::parse(
        r#"
schema = 1

[package]
id = "org.depot.example-app"
name = "Example App"
version = "1.2.3-beta.1"
description = "Sample Depot package"
license = "Apache-2.0"
category = "utilities"
tags = ["cli", "productivity", "tools"]
homepage = "https://github.com/entropiee12/depot-format"
authors = ["Depot Contributors"]
abi = "depot-abi-1"

[compatibility]
android_min = 34
architectures = ["arm64", "x86_64"]
root_required = false
abi_version = "1.0"

[[dependencies]]
id = "org.depot.libdepot"
version = "^1.0.0"
abi = "libdepot-1"

[[dependencies]]
id = "org.depot.optional-helper"
version = ">=0.2.0, <1.0.0"
optional = true
reason = "Adds optional shell integration"

[[config_files]]
path = "etc/example.toml"
description = "Main configuration file"

[[config_files]]
path = "etc/cache.conf"
preserve = false
"#,
    )
    .unwrap();

    assert_eq!(m.package.category.as_deref(), Some("utilities"));
    assert_eq!(m.package.tags.len(), 3);
    assert_eq!(
        m.compatibility.architectures,
        vec![Architecture::Arm64, Architecture::X86_64]
    );
    assert!(!m.dependencies[0].optional);
    assert!(m.dependencies[1].optional);
    // config_files preserve defaults to true
    assert!(m.config_files[0].preserve);
    assert!(!m.config_files[1].preserve);

    let toml_out = m.to_toml_string().unwrap();
    let reparsed = Manifest::parse(&toml_out).unwrap();
    assert_eq!(m, reparsed);
}

#[test]
fn rejects_bad_id() {
    let err = Manifest::parse(
        r#"
schema = 1
[package]
id = "BAD ID"
name = "x"
version = "1.0.0"
description = "d"
"#,
    )
    .unwrap_err();
    assert!(format!("{err}").contains("invalid package id"));
}

#[test]
fn rejects_wrong_schema() {
    let err = Manifest::parse(
        "schema = 2\n[package]\nid=\"a.b\"\nname=\"n\"\nversion=\"1.0.0\"\ndescription=\"d\"\n",
    )
    .unwrap_err();
    assert!(format!("{err}").contains("unsupported schema"));
}

#[test]
fn rejects_invalid_semver() {
    let err = Manifest::parse(
        r#"
schema = 1
[package]
id = "org.example.app"
name = "Example"
version = "not-semver"
description = "d"
"#,
    )
    .unwrap_err();
    assert!(format!("{err}").contains("SemVer"));
}

#[test]
fn rejects_unsupported_architecture() {
    let err = Manifest::parse(
        r#"
schema = 1
[package]
id = "org.example.app"
name = "Example"
version = "1.0.0"
description = "d"

[compatibility]
architectures = ["mips64"]
"#,
    )
    .unwrap_err();
    assert!(matches!(err, Error::ManifestParse(_)));
}

#[test]
fn accepts_aarch64_alias_canonicalizes_to_arm64() {
    let m = Manifest::parse(
        r#"
schema = 1
[package]
id = "org.example.app"
name = "Example"
version = "1.0.0"
description = "d"

[compatibility]
architectures = ["aarch64"]
"#,
    )
    .unwrap();
    assert_eq!(m.compatibility.architectures, vec![Architecture::Arm64]);
    assert_eq!(m.compatibility.architectures[0].as_str(), "arm64");
}

#[test]
fn rejects_lifecycle_hooks() {
    let err = Manifest::parse(
        r#"
schema = 1
[package]
id = "org.example.app"
name = "Example"
version = "1.0.0"
description = "d"

[hooks]
post_install = "scripts/post.sh"
"#,
    )
    .unwrap_err();
    assert!(matches!(err, Error::UnsupportedFeature(_)), "{err}");
}

#[test]
fn allows_empty_hooks_table() {
    let m = Manifest::parse(
        r#"
schema = 1
[package]
id = "org.example.app"
name = "Example"
version = "1.0.0"
description = "d"

[hooks]
"#,
    )
    .unwrap();
    assert!(!m.hooks.unwrap().has_any());
}

#[test]
fn rejects_duplicate_tags_and_deps_and_configs() {
    let dup_tags = Manifest::parse(
        r#"
schema = 1
[package]
id = "org.example.app"
name = "Example"
version = "1.0.0"
description = "d"
tags = ["Net", "net"]
"#,
    );
    assert!(dup_tags.is_err());

    let self_dep = Manifest::parse(
        r#"
schema = 1
[package]
id = "org.example.app"
name = "Example"
version = "1.0.0"
description = "d"

[[dependencies]]
id = "org.example.app"
"#,
    );
    assert!(self_dep.is_err());

    let dup_cfg = Manifest::parse(
        r#"
schema = 1
[package]
id = "org.example.app"
name = "Example"
version = "1.0.0"
description = "d"

[[config_files]]
path = "./etc/app.conf"

[[config_files]]
path = "etc/app.conf"
"#,
    );
    assert!(dup_cfg.is_err());
}

#[test]
fn rejects_bad_dependency_version_req() {
    let err = Manifest::parse(
        r#"
schema = 1
[package]
id = "org.example.app"
name = "Example"
version = "1.0.0"
description = "d"

[[dependencies]]
id = "org.example.lib"
version = "not-a-req!!!"
"#,
    )
    .unwrap_err();
    assert!(format!("{err}").contains("version requirement"));
}

#[test]
fn rejects_traversal_in_config_files() {
    let err = Manifest::parse(
        r#"
schema = 1
[package]
id = "org.example.app"
name = "Example"
version = "1.0.0"
description = "d"

[[config_files]]
path = "../outside.conf"
"#,
    )
    .unwrap_err();
    assert!(format!("{err}").contains("config_files"));
}

#[test]
fn architecture_abi_mapping_helpers() {
    assert_eq!(Architecture::Arm64.dpk_arch(), "arm64");
    assert_eq!(Architecture::Arm64.android_abi(), "arm64-v8a");
    assert_eq!(
        Architecture::Arm64.rust_android_target(),
        "aarch64-linux-android"
    );

    assert_eq!(Architecture::X86_64.dpk_arch(), "x86_64");
    assert_eq!(Architecture::X86_64.android_abi(), "x86_64");
    assert_eq!(
        Architecture::X86_64.rust_android_target(),
        "x86_64-linux-android"
    );

    for alias in ["arm64", "aarch64", "arm64-v8a", "aarch64-linux-android"] {
        assert_eq!(Architecture::from_any_abi(alias), Some(Architecture::Arm64));
    }
    for alias in ["x86_64", "x86_64-linux-android"] {
        assert_eq!(
            Architecture::from_any_abi(alias),
            Some(Architecture::X86_64)
        );
    }
    assert_eq!(Architecture::from_any_abi("armeabi-v7a"), None);
    assert_eq!(Architecture::from_any_abi("mips64"), None);
}

#[test]
fn parses_and_validates_provides_conflicts_replaces() {
    let m = Manifest::parse(
        r#"
schema = 1
provides = ["org.example.virtual-shell"]

[package]
id = "org.example.app"
name = "Example"
version = "1.0.0"
description = "d"

[[conflicts]]
id = "org.example.old-app"
version = "<2.0.0"
reason = "Incompatible config layout"

[[replaces]]
id = "org.example.legacy-app"
version = "^1.0.0"
"#,
    )
    .unwrap();
    assert_eq!(m.provides, vec!["org.example.virtual-shell"]);
    assert_eq!(m.conflicts.len(), 1);
    assert_eq!(m.conflicts[0].id, "org.example.old-app");
    assert_eq!(m.replaces.len(), 1);
    assert_eq!(m.replaces[0].id, "org.example.legacy-app");

    // Self-provide rejected
    assert!(Manifest::parse(
        r#"
schema = 1
provides = ["org.example.app"]
[package]
id = "org.example.app"
name = "Example"
version = "1.0.0"
description = "d"
"#
    )
    .is_err());

    // Duplicate conflicts rejected
    assert!(Manifest::parse(
        r#"
schema = 1
[package]
id = "org.example.app"
name = "Example"
version = "1.0.0"
description = "d"
[[conflicts]]
id = "org.example.other"
[[conflicts]]
id = "org.example.other"
"#
    )
    .is_err());

    // Invalid replaces version requirement rejected
    assert!(Manifest::parse(
        r#"
schema = 1
[package]
id = "org.example.app"
name = "Example"
version = "1.0.0"
description = "d"
[[replaces]]
id = "org.example.other"
version = "not-a-req!!!"
"#
    )
    .is_err());
}

#[test]
fn rejects_duplicate_config_files_with_repeated_slashes() {
    let err = Manifest::parse(
        r#"
schema = 1
[package]
id = "org.example.app"
name = "Example"
version = "1.0.0"
description = "d"

[[config_files]]
path = "etc/app.conf"

[[config_files]]
path = "etc//./app.conf"
"#,
    )
    .unwrap_err();
    assert!(format!("{err}").contains("duplicate config_files"));
}

#[test]
fn rejects_manifest_edge_cases_and_accepts_semver_build_metadata() {
    // Valid SemVer with prerelease + build metadata
    let m = Manifest::parse(
        r#"
schema = 1
[package]
id = "org.example.app"
name = "Example"
version = "2.1.0-alpha.3+build.42"
description = "d"
"#,
    )
    .unwrap();
    assert_eq!(m.parsed_version().unwrap().build.as_str(), "build.42");

    // Package ID edge cases: leading dot, trailing dot, consecutive dots, too short
    for bad_id in [".org.app", "org.app.", "org..app", "ab"] {
        let input = format!(
            "schema = 1\n[package]\nid = \"{bad_id}\"\nname = \"n\"\nversion = \"1.0.0\"\ndescription = \"d\"\n"
        );
        assert!(
            Manifest::parse(&input).is_err(),
            "expected {bad_id} rejected"
        );
    }

    // Whitespace-only ABI and control characters in category/tags
    for bad_manifest in [
        r#"
schema = 1
[package]
id = "org.example.app"
name = "Example"
version = "1.0.0"
description = "d"
abi = "   "
"#,
        r#"
schema = 1
[package]
id = "org.example.app"
name = "Example"
version = "1.0.0"
description = "d"
category = "tools\u0007"
"#,
        r#"
schema = 1
[package]
id = "org.example.app"
name = "Example"
version = "1.0.0"
description = "d"
tags = ["ok", "   "]
"#,
        r#"
schema = 1
[package]
id = "org.example.app"
name = "Example"
version = "1.0.0"
description = "d"
[compatibility]
architectures = ["arm64", "arm64"]
"#,
        r#"
schema = 1
[package]
id = "org.example.app"
name = "Example"
version = "1.0.0"
description = "d"
[[dependencies]]
id = "org.example.lib"
[[dependencies]]
id = "org.example.lib"
"#,
        r#"
schema = 1
provides = ["org.example.virt", "org.example.virt"]
[package]
id = "org.example.app"
name = "Example"
version = "1.0.0"
description = "d"
"#,
        r#"
schema = 1
[package]
id = "org.example.app"
name = "Example"
version = "1.0.0"
description = "d"
[[conflicts]]
id = "org.example.app"
"#,
    ] {
        assert!(
            Manifest::parse(bad_manifest).is_err(),
            "expected manifest rejected:\n{bad_manifest}"
        );
    }
}

#[test]
fn normalize_is_idempotent_and_deterministic() {
    let raw_a = r#"
schema = 1
provides = ["org.example.z-virt", "org.example.a-virt", "org.example.z-virt"]

[package]
id = "org.example.app"
name = "Example"
version = "1.0.0"
description = "d"
tags = ["zeta", "Alpha", "alpha", "  beta "]

[compatibility]
architectures = ["x86_64", "arm64", "arm64"]

[[conflicts]]
id = "org.example.c2"
version = "<1.0.0"

[[conflicts]]
id = "org.example.c1"

[[conflicts]]
id = "org.example.c1"

[[replaces]]
id = "org.example.r2"

[[replaces]]
id = "org.example.r1"

[[config_files]]
path = "etc/z.conf"

[[config_files]]
path = "./etc//a.conf"

[[config_files]]
path = "etc/a.conf"
"#;

    let raw_b = r#"
schema = 1
provides = ["org.example.a-virt", "org.example.z-virt"]

[package]
id = "org.example.app"
name = "Example"
version = "1.0.0"
description = "d"
tags = ["beta", "Alpha", "zeta"]

[compatibility]
architectures = ["arm64", "x86_64"]

[[conflicts]]
id = "org.example.c1"

[[conflicts]]
id = "org.example.c2"
version = "<1.0.0"

[[replaces]]
id = "org.example.r1"

[[replaces]]
id = "org.example.r2"

[[config_files]]
path = "etc/a.conf"

[[config_files]]
path = "etc/z.conf"
"#;

    let mut a: Manifest = toml::from_str(raw_a).unwrap();
    a.normalize();
    let once = a.clone();
    a.normalize();
    assert_eq!(a, once, "normalize must be idempotent");
    a.validate().unwrap();

    let b: Manifest = toml::from_str(raw_b).unwrap();
    let b = b.normalized();
    b.validate().unwrap();

    assert_eq!(a.to_toml_string().unwrap(), b.to_toml_string().unwrap());
    assert_eq!(a.package.tags, vec!["Alpha", "beta", "zeta"]);
    assert_eq!(
        a.compatibility.architectures,
        vec![Architecture::Arm64, Architecture::X86_64]
    );
    assert_eq!(a.provides, vec!["org.example.a-virt", "org.example.z-virt"]);
    assert_eq!(a.conflicts.len(), 2);
    assert_eq!(a.replaces.len(), 2);
    assert_eq!(
        a.config_files
            .iter()
            .map(|c| c.path.as_str())
            .collect::<Vec<_>>(),
        vec!["etc/a.conf", "etc/z.conf"]
    );
}

#[test]
fn normalize_preserves_validation_failures() {
    let mut invalid: Manifest = toml::from_str(
        r#"
schema = 1
[package]
id = "org.example.app"
name = "Example"
version = "not-semver"
description = "d"
tags = ["b", "a", "a"]

[[config_files]]
path = "../outside.conf"
"#,
    )
    .unwrap();
    invalid.normalize();
    assert_eq!(invalid.package.tags, vec!["a", "b"]);
    assert!(invalid.validate().is_err());
}

#[test]
fn rich_metadata_round_trips_normalizes_and_validates() {
    let raw_a = r#"
schema = 1
[package]
id = "org.example.rich"
name = "Rich App"
version = "1.2.0"
description = "Package with rich metadata"
icon = "./assets//icon.png"
screenshots = ["assets/shot2.png", "https://example.org/shot1.png", "./assets//shot2.png"]
changelog = "  Added dark mode.\nFixed sync retry.  "
"#;

    let raw_b = r#"
schema = 1
[package]
id = "org.example.rich"
name = "Rich App"
version = "1.2.0"
description = "Package with rich metadata"
icon = "assets/icon.png"
screenshots = ["https://example.org/shot1.png", "assets/shot2.png"]
changelog = "Added dark mode.\nFixed sync retry."
"#;

    let mut a: Manifest = toml::from_str(raw_a).unwrap();
    a.normalize();
    let once = a.clone();
    a.normalize();
    assert_eq!(a, once, "rich metadata normalization must be idempotent");
    a.validate().unwrap();

    let b = Manifest::parse(raw_b).unwrap().normalized();
    assert_eq!(a.to_toml_string().unwrap(), b.to_toml_string().unwrap());
    assert_eq!(a.package.icon.as_deref(), Some("assets/icon.png"));
    assert_eq!(
        a.package.screenshots,
        vec![
            "assets/shot2.png".to_string(),
            "https://example.org/shot1.png".to_string(),
        ]
    );
    assert_eq!(
        a.package.changelog.as_deref(),
        Some("Added dark mode.\nFixed sync retry.")
    );

    // Reject plaintext http://, path traversal, absolute paths, duplicate screenshots, blank changelog
    for bad in [
        "icon = \"http://example.org/icon.png\"",
        "icon = \"../escape.png\"",
        "icon = \"/etc/icon.png\"",
        "icon = \"https://\"",
        "screenshots = [\"assets/a.png\", \"./assets/a.png\"]",
        "screenshots = [\"http://example.org/s.png\"]",
        "changelog = \"   \"",
    ] {
        let input = format!(
            "schema = 1\n[package]\nid = \"org.example.rich\"\nname = \"R\"\nversion = \"1.0.0\"\ndescription = \"d\"\n{bad}\n"
        );
        assert!(Manifest::parse(&input).is_err(), "expected rejected: {bad}");
    }
}
