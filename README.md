# bakprobe

**Verify database backups by actually loading them.**

Cron backups of SQLite and MySQL/MariaDB fail quietly. `mysqldump` gets killed half-way,
the disk fills up, a pipe breaks, `gzip` writes a truncated file, a table vanishes from the
schema. The job still exits with status 0, and nobody notices until the day you need the
backup.

`bakprobe` opens each backup in an isolated temporary location and runs deterministic
checks on it. It returns clean exit codes and JSON, so cron, CI or your monitoring can alert
on a bad backup.

- **SQLite**: snapshots the file with the Online Backup API (or decompresses `.gz`/`.zst`) into
  a private temp dir, then runs `PRAGMA integrity_check`, `PRAGMA foreign_key_check`, exact row
  counts and schema extraction.
- **MySQL/MariaDB dumps** (`.sql`, `.sql.gz`, `.sql.zst`): a streaming static analysis that
  detects truncation, unterminated statements, unbalanced `LOCK`/`UNLOCK` and `DISABLE`/`ENABLE
  KEYS` markers, a missing `-- Dump completed` footer, and `mysqldump: Got error` lines that
  leaked into the file. It counts rows per table and is aware of string literals. It can also
  restore the dump into a throwaway database (on your server or a disposable `mysql:8` or
  `mariadb:11` container), check that the restored row counts match the dump, and always drop
  the temporary database afterwards.
- **Regression detection**: saves a manifest of each backup and fails if a table disappears, a
  column is removed or changes type, or a table loses more than *N*% of its rows.
- **Batch mode**: verifies a backup directory from a TOML config, checks freshness, keeps rolling
  baselines and calls a webhook on failure.

Source backups are only ever opened read-only, and database credentials never appear in
output, logs, JSON reports or manifests. The only runtime dependency is `tomli`, and only on
Python 3.10.

## Install

```bash
pip install bakprobe            # SQLite + .sql/.sql.gz
pip install 'bakprobe[zstd]'    # adds .zst support
```

Requires Python 3.10+. Restore mode needs either a `mysql`/`mariadb` client on `PATH`
(`--mysql-url`) or Docker (`--docker`).

## Quickstart

```console
$ bakprobe sqlite backups/app-2026-12-18.db.gz
bakprobe sqlite backups/app-2026-12-18.db.gz
  PASS  exists             53.1 KiB, sha256 953141377a9b...
  SKIP  checksum           no expected checksum given and no .sha256 sidecar
  PASS  decompress         gzip stream complete
  PASS  snapshot           decompressed gzip -> isolated temp copy (412.0 KiB)
  PASS  sqlite_header      SQLite format 3
  PASS  integrity_check    PRAGMA integrity_check: ok
  PASS  foreign_key_check  0 violations
  PASS  tables             3 tables, 3,601 rows
RESULT: PASS  sqlite  backups/app-2026-12-18.db.gz  3 tables, 3,601 rows  0.01s
$ echo $?
0
```

A truncated dump. The `gzip` stream was cut off and `mysqldump` was killed mid-`INSERT`:

```console
$ bakprobe sql shop-truncated.sql.gz
bakprobe sql shop-truncated.sql.gz
  PASS  exists        993 B, sha256 8c07e1010921...
  SKIP  checksum      no expected checksum given and no .sha256 sidecar
  FAIL  decompress    gzip stream is truncated (ended before the end-of-stream marker)
  PASS  not_empty     42 statement lines, 2.6 KiB
  PASS  header        MySQL dump 10.13  Distrib 8.0.36, for Linux (x86_64)
  PASS  error_output  no dump-tool error output in file
  FAIL  statements    truncated dump: INSERT INTO `customers` starting at line 74 ends inside a value tuple
  FAIL  markers       unbalanced DDL/DML markers: LOCK TABLES x2 vs UNLOCK TABLES x1; DISABLE KEYS x2 vs ENABLE KEYS x1
  FAIL  footer        missing '-- Dump completed' footer (dump did not finish?)
  PASS  tables        2 tables, 4 rows
RESULT: FAIL  sql  shop-truncated.sql.gz  2 tables, 4 rows  0.00s
$ echo $?
1
```

Catch a regression between two nights. Last night's backup is a perfectly healthy database,
but it lost a table and most of its orders:

```console
$ bakprobe sqlite backups/app-2026-12-18.db.gz --save-manifest app-day1.json -q
PASS  sqlite  backups/app-2026-12-18.db.gz  3 tables, 3,601 rows  0.01s
$ bakprobe sqlite backups/app-2026-12-19.db.gz --save-manifest app-day2.json -q
PASS  sqlite  backups/app-2026-12-19.db.gz  2 tables, 2,100 rows  0.01s
$ bakprobe diff app-day1.json app-day2.json --max-drop-pct 20
bakprobe diff app-day1.json -> app-day2.json
  PASS  baseline_manifest     manifest checksum ok
  PASS  current_manifest      manifest checksum ok
  PASS  current_verification  current backup passed verification
  FAIL  tables                1 table(s) disappeared: settings
  PASS  columns               no column changes
  FAIL  row_counts            1 table(s) lost more than 20% of rows; worst: orders 2,400 -> 900 (-62.5%)
RESULT: FAIL  diff  app-day1.json -> app-day2.json  0.00s
$ echo $?
1
```

## Commands

| Command | What it does |
| --- | --- |
| `bakprobe sqlite <file>` | Verify a SQLite database (`.db`, `.sqlite`, optionally `.gz`/`.zst`) |
| `bakprobe sql <file>` | Verify a mysqldump/mariadb-dump file (`.sql`, `.sql.gz`, `.sql.zst`); optionally restore it |
| `bakprobe diff <baseline.json> <current.json>` | Compare two manifests and fail on regressions |
| `bakprobe verify-dir <dir> --config bakprobe.toml` | Batch-verify a directory with freshness checks, baselines and a webhook |

Common options for `sqlite` and `sql`:

| Option | Meaning |
| --- | --- |
| `--json` | Print a JSON report on stdout |
| `-q`, `--quiet` | Print only the result line |
| `--save-manifest FILE` | Write a manifest for later `bakprobe diff`. It is also written for failed backups, with `verified_ok: false` |
| `--sha256 HEX` | Expected SHA-256 of the file as stored. If omitted, a `<file>.sha256` sidecar in `sha256sum` format is used when present |
| `--max-age-hours H` | Fail if the file's mtime is older than *H* hours |
| `--min-size BYTES` | Fail if the file is smaller |
| `--expect-table NAME` | Fail if the table is missing (repeatable) |
| `--allow-empty` | Do not fail a backup that contains no tables |

`sqlite` only: `--quick` (`quick_check` instead of the full `integrity_check`),
`--allow-fk-violations` (report them as warnings), and `--snapshot {auto,backup-api,copy}`.

`sql` only: `--allow-missing-footer` (useful for dump tools that do not write one),
`--no-row-count` (skip per-row parsing of huge dumps), and the restore options below.

`diff`: `--max-drop-pct PCT` (default 20), `--min-baseline-rows N` (ignore drops in tiny
tables), `--allow-schema-changes`, and `--ignore-table GLOB` (repeatable).

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | All checks passed. Warnings are allowed |
| `1` | A backup failed verification, is missing or stale, or regressed against its baseline |
| `2` | Usage or configuration error: bad arguments, unreadable config or manifest, or missing tooling |

A missing backup file counts as a **verification failure** (`1`), because that is exactly the
problem you want to be alerted about.

## What is checked

**SQLite** (`bakprobe sqlite`)

| Check | Fails when |
| --- | --- |
| `exists`, `size` | The file is missing, unreadable, empty or below `--min-size` |
| `checksum` | It doesn't match `--sha256` or the `.sha256` sidecar |
| `freshness` | The mtime is older than `--max-age-hours` |
| `decompress` | The `.gz`/`.zst` stream is truncated or corrupt |
| `snapshot` | The file cannot be copied into the temp dir |
| `sqlite_header` | The file is not a SQLite 3 database, e.g. an HTML error page or a double-compressed file |
| `integrity_check` | `PRAGMA integrity_check` (or `quick_check`) reports anything other than `ok` |
| `foreign_key_check` | There are foreign-key violations (a warning with `--allow-fk-violations`) |
| `tables`, `row_counts` | There are no tables, or a table cannot be read |
| `expected_tables` | A table named with `--expect-table` is missing |

An uncompressed source is copied with `sqlite3.Connection.backup()` from a `mode=ro`
connection. This gives a consistent snapshot even if the database is live, and never writes to
the source. If SQLite refuses to open the file at all, bakprobe falls back to a byte copy so
that the check step can diagnose it.

**SQL dumps** (`bakprobe sql`)

| Check | Fails when |
| --- | --- |
| `decompress` | The `.gz`/`.zst` stream is truncated or corrupt |
| `sql_text` | The payload is binary, e.g. double-compressed |
| `not_empty` | There are no SQL statements, only comments or nothing |
| `header` | *(warning only)* There is no `-- MySQL dump` / `-- MariaDB dump` header |
| `error_output` | Tool stderr leaked into the file: `mysqldump: Got error…`, `mysqldump: [Warning] Using a password…` |
| `statements` | The dump ends inside an `INSERT`, a `CREATE TABLE` or any unterminated statement |
| `markers` | `LOCK`/`UNLOCK TABLES` or `DISABLE`/`ENABLE KEYS` don't pair up, or `DELIMITER` is not reset |
| `footer` | `-- Dump completed` is missing or is not the last statement |
| `tables`, `expected_tables` | There are no tables, or an expected table is missing |
| `restore`, `restore_row_match`, `restore_cleanup` | *(restore mode)* The load fails, restored row counts differ from the dump's `INSERT`s, or the temporary database cannot be dropped |

Row counting tokenizes `VALUES` tuples and handles quotes, backslash escapes, doubled quotes
and multi-line statements, so a value such as `'Cy),(trap'` does not inflate the count.

## Restoring dumps into a throwaway database

Static checks catch truncation. A restore also proves that the server accepts the SQL.

```bash
# Disposable container (needs Docker). Started for this run, removed afterwards.
bakprobe sql nightly.sql.gz --docker mysql:8.4
bakprobe sql nightly.sql.gz --docker mariadb:11

# An existing server. Keep the password out of `ps` and shell history:
export BAKPROBE_MYSQL_URL='mysql://bakprobe:s3cret@db-verify.internal:3306/'
bakprobe sql nightly.sql.gz --restore
```

How the restore works:

1. bakprobe creates a database named `bakprobe_tmp_<random>`.
2. It neutralizes the dump's `CREATE DATABASE` and `USE` lines, so all objects land in that
   database.
3. It streams the dump through the `mysql`/`mariadb` client.
4. It reads exact `COUNT(*)` values and the column types from `information_schema`.
5. It drops the database in a `finally` block, so cleanup also happens when the load fails or
   bakprobe receives `SIGTERM`.

Credentials for `--mysql-url`/`BAKPROBE_MYSQL_URL` reach the client through a `0600` option
file in a private temp dir, never through the command line.

> **Use a dedicated, low-privilege account, or `--docker`.** A dump can contain arbitrary SQL,
> including triggers, routines, and statements that touch other schemas. Give the verification
> user rights only on the temporary schemas:
>
> ```sql
> CREATE USER 'bakprobe'@'%' IDENTIFIED BY '…';
> GRANT ALL PRIVILEGES ON `bakprobe\_tmp\_%`.* TO 'bakprobe'@'%';
> ```
>
> Dumps that contain `DEFINER=` clauses for other users also need `SET_USER_ID`/`SUPER`
> (MySQL) or `SET USER`/`SUPER` (MariaDB), or a dump post-processed to remove the clauses.
> Multi-database dumps (`--all-databases`, `--databases a b`) are refused in restore mode, but
> their static checks still run.

## Batch mode: `verify-dir`

Example `bakprobe.toml` (also available as [`examples/bakprobe.toml`](examples/bakprobe.toml)):

```toml
manifest_dir = "/var/lib/bakprobe"         # rolling baselines; relative paths are relative to this file
webhook_url_env = "BAKPROBE_WEBHOOK_URL"   # read the webhook from the environment
notify = "failure"                         # failure | always | never

[defaults]                                  # applies to every [[backup]] unless overridden
max_age_hours = 26
max_drop_pct = 20

[[backup]]
name = "app"
pattern = "app-*.db.gz"                     # glob relative to the directory; the newest match is checked
expect_tables = ["users", "orders"]

[[backup]]
name = "shop"
pattern = "mysql/shop-*.sql.gz"
restore = "docker"                          # none | docker | mysql
docker_image = "mysql:8.4"
ignore_tables = ["sessions", "cache_*"]     # volatile tables left out of the regression diff
```

```console
$ bakprobe verify-dir /backups --config bakprobe.toml
bakprobe verify-dir /backups

[app] /backups/app-2026-12-18.db.gz
  PASS  exists             53.1 KiB, sha256 953141377a9b...
  SKIP  checksum           no expected checksum given and no .sha256 sidecar
  PASS  freshness          0.0h old (max 26h)
  PASS  decompress         gzip stream complete
  PASS  snapshot           decompressed gzip -> isolated temp copy (412.0 KiB)
  PASS  sqlite_header      SQLite format 3
  PASS  integrity_check    PRAGMA integrity_check: ok
  PASS  foreign_key_check  0 violations
  PASS  tables             3 tables, 3,601 rows
  PASS  expected_tables    all 2 expected tables present
  baseline: created

[shop] /backups/shop-2026-12-18.sql.gz
  PASS  exists        1.8 KiB, sha256 66f34e40c505...
  ...
  PASS  tables        3 tables, 9 rows
  baseline: created

RESULT: PASS  2 backup file(s) verified, all passed
```

For each `[[backup]]` entry, `verify-dir` does the following:

- It picks the **newest** matching file by mtime, or every match with `select = "all"`. Only the
  newest file is subject to `max_age_hours`.
- It fails if no file matches. A directory that doesn't exist, such as an unmounted volume,
  counts as a failure, not a usage error.
- It compares the result with the last good manifest in `manifest_dir`, then replaces that
  baseline **only if verification and the diff both passed**. A bad backup never becomes the
  new baseline. After an intentional data cleanup, run once with `--rebaseline` to accept the
  new state, or use `--no-update-baselines` for read-only runs.
- On failure it POSTs JSON to the webhook: `{"text": "...", "bakprobe": {...}}`. The `text` field
  makes it work as a Slack incoming webhook as-is. The webhook URL itself is treated as a secret
  and appears in output only as `https://hooks.slack.com/***`.

Per-backup keys: `name`, `pattern`, `type` (`sqlite`/`sql`, inferred from the pattern),
`select`, `max_age_hours`, `min_size_bytes`, `expect_tables`, `allow_empty`, `quick`,
`allow_fk_violations`, `require_footer`, `count_rows`, `restore`, `docker_image`,
`mysql_url_env`, `mysql_client`, `max_drop_pct`, `min_baseline_rows`, `allow_schema_changes`
and `ignore_tables`. Unknown keys are rejected with exit code `2`, so a typo can't silently
disable a check. Credentials for `restore = "mysql"` are only ever read from the environment
variable named by `mysql_url_env`, never from the config file.

CLI overrides: `--max-age-hours`, `--manifest-dir`, `--webhook`, `--notify`,
`--no-update-baselines`, `--rebaseline`, `--json` and `-q`.

## Running it from cron

```cron
# Back up at 02:00, verify at 02:30. Mail on failure via cron's MAILTO,
# and alert Slack through the webhook configured in bakprobe.toml.
MAILTO=ops@example.com
BAKPROBE_WEBHOOK_URL=https://hooks.slack.com/services/T000/B000/XXXXXXXX
30 2 * * * bakprobe verify-dir /backups --config /etc/bakprobe.toml -q || echo "backup verification failed (exit $?)"
```

Or wrap your existing backup job:

```bash
#!/bin/sh
set -eu
out=/backups/shop-$(date +%F).sql.gz
mysqldump --single-transaction --routines --triggers shop | gzip > "$out"
sha256sum "$out" > "$out.sha256"
bakprobe sql "$out" --max-age-hours 1 --expect-table orders --json > "$out.report.json"
```

## GitHub Actions

```yaml
name: verify-backups
on:
  schedule: [{ cron: "30 3 * * *" }]
  workflow_dispatch:

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install 'bakprobe[zstd]'
      - name: Fetch last night's dump
        run: aws s3 cp s3://my-backups/shop/latest.sql.gz ./shop.sql.gz
        env:
          AWS_ACCESS_KEY_ID: ${{ secrets.AWS_ACCESS_KEY_ID }}
          AWS_SECRET_ACCESS_KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
      - name: Verify (static checks + restore into a throwaway MySQL container)
        run: bakprobe sql shop.sql.gz --docker mysql:8.4 --max-age-hours 26 --json | tee report.json
      - uses: actions/upload-artifact@v4
        if: always()
        with: { name: bakprobe-report, path: report.json }
```

## JSON output

Every command accepts `--json`. Single-backup reports look like this:

```json
{
  "bakprobe_version": "0.1.0",
  "kind": "sql",
  "target": "shop.sql.gz",
  "ok": false,
  "status": "fail",
  "duration_s": 0.006,
  "checks": [
    {"name": "decompress", "status": "fail", "message": "gzip stream is truncated (ended before the end-of-stream marker)", "details": {"bytes_recovered": 2699}},
    {"name": "statements", "status": "fail", "message": "truncated dump: INSERT INTO `customers` starting at line 74 ends inside a value tuple"}
  ],
  "manifest": {"format": 1, "schema_hash": "…", "tables": {"customers": {"row_count": 4, "columns": [...]}}, "manifest_sha256": "…"}
}
```

`status` is one of `pass`, `warn`, `fail` or `skip`. Manifests carry a `manifest_sha256` over
their own canonical JSON, and `bakprobe diff` fails on a manifest that has been edited or
damaged.

## Library use

```python
from bakprobe import SqliteOptions, diff_manifests, load_manifest, verify_sql_dump, verify_sqlite

report = verify_sqlite("backups/app.db.gz", SqliteOptions(max_age_hours=26))
if not report.ok:
    for check in report.failures:
        print(check.name, check.message)

report.manifest.save("manifests/app.json")
regression = diff_manifests(load_manifest("manifests/app-yesterday.json"), report.manifest)
```

## Limitations

- Static analysis targets the output of `mysqldump` and `mariadb-dump`. Other tools work if
  they emit standard `INSERT … VALUES` statements; use `--allow-missing-footer` when they don't
  write the footer. Dumps produced with `NO_BACKSLASH_ESCAPES` can confuse row counting. Use
  `--no-row-count` for those.
- Restoring a MySQL 8 dump into MariaDB, or the other way round, can fail on server-specific
  syntax such as `utf8mb4_0900_ai_ci` or `/*!80016 … */`. Restore into the same family and
  major version that produced the dump.
- `bakprobe` checks that a backup is complete and internally consistent. It cannot know
  whether the data is *correct*. Combine it with `--expect-table`, `diff` thresholds and
  application-level checks.

## License

[MIT](LICENSE)
