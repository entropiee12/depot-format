# depot-format

Shared package-format library for the Depot ecosystem.

`depot-format` provides the shared `.dpk` archive (PAX TAR + Zstandard), `depot.toml` manifest, validation, and integrity digest types used by both the Depot engine and the Depot SDK without forcing a copyleft dependency on developer tooling.

## Related repositories

- [depot](https://github.com/entropiee12/depot) — Android application (GPL-3.0-or-later)
- [libdepot](https://github.com/entropiee12/libdepot) — Core package-management engine (GPL-3.0-or-later)
- [depot-cli](https://github.com/entropiee12/depot-cli) — Command-line client (GPL-3.0-or-later)
- [depot-sdk](https://github.com/entropiee12/depot-sdk) — Package authoring and repository tooling (Apache-2.0)
- [depot-format](https://github.com/entropiee12/depot-format) — Shared package-format library (Apache-2.0)
- [depot-spec](https://github.com/entropiee12/depot-spec) — Authoritative format and repository specifications (CC BY-SA 4.0)

## Build and test

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

- Code: [Apache-2.0](LICENSE)
- Documentation: CC BY-SA 4.0
