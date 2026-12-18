# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-18

### Added

- `bakprobe sqlite`: snapshots the database with the Online Backup API or by decompressing
  `.gz`/`.zst` into a private temp dir, then runs `integrity_check`/`quick_check` and
  `foreign_key_check`, counts rows exactly and extracts the schema.
- `bakprobe sql`: streaming static analysis of mysqldump and mariadb-dump files. It detects
  truncated `gzip`/`zstd` streams, unterminated statements, unbalanced
  `LOCK`/`UNLOCK` and `DISABLE`/`ENABLE KEYS` markers, a missing footer and leaked tool error
  output, and counts rows per table with awareness of string literals.
- Optional restore of dumps into a throwaway `bakprobe_tmp_*` database on an existing server
  (`--mysql-url` or `BAKPROBE_MYSQL_URL`) or in a disposable container (`--docker mysql:8` or
  `mariadb:11`). Restored row counts are cross-checked against the dump, and the temporary
  database is always dropped.
- `bakprobe diff`: compares manifests and detects missing tables, removed or retyped columns,
  row-count drops beyond `--max-drop-pct`, failed verification and tampered manifests.
- `bakprobe verify-dir`: batch verification driven by TOML, with freshness checks, rolling
  baselines, `select = "all"` and webhook notifications.
- `--json` output, `--save-manifest`, `.sha256` sidecar support, and exit codes 0, 1 and 2.
- Credential redaction across output, logs, JSON reports, manifests and webhook payloads.

[Unreleased]: https://github.com/your-org/bakprobe/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/your-org/bakprobe/releases/tag/v0.1.0
