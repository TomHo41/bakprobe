"""Verify SQLite backups by snapshotting them into a temp dir and checking the copy."""

from __future__ import annotations

import contextlib
import logging
import shutil
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Literal

from bakprobe.common import check_expected_tables, check_source
from bakprobe.errors import DecompressionError
from bakprobe.fileio import Compression, decompress_to, temp_workdir
from bakprobe.manifest import ColumnInfo, Manifest, TableInfo
from bakprobe.report import Report, human_bytes

log = logging.getLogger(__name__)

SQLITE_MAGIC = b"SQLite format 3\x00"
MAX_REPORTED_PROBLEMS = 20

SnapshotMode = Literal["auto", "backup-api", "copy"]


@dataclass
class SqliteOptions:
    expected_sha256: str | None = None
    max_age_hours: float | None = None
    min_size_bytes: int = 1
    expect_tables: Sequence[str] = field(default_factory=tuple)
    allow_empty: bool = False
    """Pass a database with no tables (normally a sign of a broken backup)."""
    quick: bool = False
    """Use ``PRAGMA quick_check`` instead of the slower full ``integrity_check``."""
    allow_fk_violations: bool = False
    """Report foreign-key violations as warnings instead of failures."""
    snapshot: SnapshotMode = "auto"
    """How an uncompressed source is copied: the Online Backup API, a plain byte
    copy, or ``auto`` (backup API, falling back to a byte copy if the source
    cannot be opened by SQLite)."""


def quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _ro_uri(path: Path) -> str:
    return path.resolve().as_uri() + "?mode=ro"


def _snapshot(path: Path, compression: Compression, dest: Path, mode: SnapshotMode) -> str:
    """Materialize the source into ``dest`` without ever writing to the source."""
    if compression != "none":
        decompress_to(path, dest, compression)
        return f"decompressed {compression}"
    if mode in ("auto", "backup-api"):
        try:
            with (
                contextlib.closing(sqlite3.connect(_ro_uri(path), uri=True)) as src,
                contextlib.closing(sqlite3.connect(dest)) as dst,
            ):
                src.backup(dst)
            return "sqlite3 online backup API"
        except sqlite3.Error as exc:
            if mode == "backup-api":
                raise
            log.debug("backup API snapshot failed (%s); falling back to byte copy", exc)
            for leftover in (dest, dest.with_name(dest.name + "-journal")):
                leftover.unlink(missing_ok=True)
    shutil.copyfile(path, dest)
    return "byte copy"


def verify_sqlite(
    path: str | Path,
    options: SqliteOptions | None = None,
    *,
    now: datetime | None = None,
) -> Report:
    """Verify a SQLite database file (optionally ``.gz``/``.zst`` compressed).

    The source file is opened read-only; all work happens on a private copy in a
    temporary directory that is removed before this function returns.
    """
    opts = options or SqliteOptions()
    src_path = Path(path)
    report = Report(kind="sqlite", target=str(path))
    source = check_source(
        report,
        src_path,
        expected_sha256=opts.expected_sha256,
        max_age_hours=opts.max_age_hours,
        min_size_bytes=opts.min_size_bytes,
        now=now,
    )
    if source is None:
        return report.finish()

    with temp_workdir("bakprobe-sqlite-") as work:
        snapshot = work / "snapshot.db"
        try:
            method = _snapshot(src_path, source.compression, snapshot, opts.snapshot)  # type: ignore[arg-type]
        except DecompressionError as exc:
            report.fail("decompress", str(exc))
            return report.finish()
        except (sqlite3.Error, OSError) as exc:
            report.fail("snapshot", f"could not snapshot database: {exc}")
            return report.finish()
        payload_size = snapshot.stat().st_size
        if source.compression != "none":
            report.ok_("decompress", f"{source.compression} stream complete")
        report.ok_("snapshot", f"{method} -> isolated temp copy ({human_bytes(payload_size)})")

        with open(snapshot, "rb") as fh:
            header = fh.read(100)
        if not header.startswith(SQLITE_MAGIC):
            report.fail("sqlite_header", "not a SQLite 3 database (bad file header)")
            return report.finish()
        if len(header) < 100:
            report.fail("sqlite_header", "file is shorter than the 100-byte SQLite header")
            return report.finish()
        report.ok_("sqlite_header", "SQLite format 3")

        tables = _inspect(snapshot, opts, report)

    if tables is not None:
        report.manifest = Manifest(
            kind="sqlite",
            engine="sqlite",
            source=source,
            tables=tables,
            row_count_source="sqlite",
            payload_size_bytes=payload_size,
            extra={"sqlite_library_version": sqlite3.sqlite_version},
        )
    return _seal(report)


def _seal(report: Report) -> Report:
    report.finish()
    if report.manifest is not None:
        report.manifest.checks = report.check_statuses()
        report.manifest.verified_ok = report.ok
    return report


def _inspect(db: Path, opts: SqliteOptions, report: Report) -> dict[str, TableInfo] | None:
    try:
        conn = sqlite3.connect(db)
    except sqlite3.Error as exc:
        report.fail("open", f"cannot open snapshot: {exc}")
        return None
    with contextlib.closing(conn):
        try:
            conn.execute("PRAGMA query_only = 1")
        except sqlite3.DatabaseError as exc:
            report.fail("open", f"cannot open snapshot: {exc}")
            return None
        _integrity(conn, opts, report)
        _foreign_keys(conn, opts, report)
        return _tables(conn, opts, report)


def _integrity(conn: sqlite3.Connection, opts: SqliteOptions, report: Report) -> None:
    pragma = "quick_check" if opts.quick else "integrity_check"
    try:
        rows = conn.execute(f"PRAGMA {pragma}({MAX_REPORTED_PROBLEMS})").fetchall()
    except sqlite3.DatabaseError as exc:
        report.fail("integrity_check", f"{pragma} could not run: {exc}")
        return
    messages = [str(r[0]) for r in rows]
    if messages == ["ok"]:
        report.ok_("integrity_check", f"PRAGMA {pragma}: ok")
    else:
        report.fail(
            "integrity_check",
            f"PRAGMA {pragma} reported {len(messages)} problem(s): {messages[0]}",
            problems=messages,
        )


def _foreign_keys(conn: sqlite3.Connection, opts: SqliteOptions, report: Report) -> None:
    try:
        rows = conn.execute("PRAGMA foreign_key_check").fetchall()
    except sqlite3.DatabaseError as exc:
        report.fail("foreign_key_check", f"foreign_key_check could not run: {exc}")
        return
    if not rows:
        report.ok_("foreign_key_check", "0 violations")
        return
    by_table: dict[str, int] = {}
    for row in rows:
        by_table[str(row[0])] = by_table.get(str(row[0]), 0) + 1
    message = f"{len(rows)} foreign key violation(s) in {', '.join(sorted(by_table))}"
    if opts.allow_fk_violations:
        report.warn("foreign_key_check", message, violations_by_table=by_table)
    else:
        report.fail("foreign_key_check", message, violations_by_table=by_table)


def _tables(
    conn: sqlite3.Connection, opts: SqliteOptions, report: Report
) -> dict[str, TableInfo] | None:
    try:
        names = [
            str(r[0])
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' "
                "AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name"
            )
        ]
    except sqlite3.DatabaseError as exc:
        report.fail("tables", f"cannot read schema: {exc}")
        return None

    tables: dict[str, TableInfo] = {}
    unreadable: dict[str, str] = {}
    for name in names:
        info = TableInfo(name=name)
        try:
            for _cid, col, ctype, notnull, _default, pk in conn.execute(
                f"PRAGMA table_info({quote_ident(name)})"
            ):
                info.columns.append(
                    ColumnInfo(
                        name=str(col),
                        type=str(ctype or ""),
                        nullable=not bool(notnull),
                        primary_key=bool(pk),
                    )
                )
            row = conn.execute(f"SELECT COUNT(*) FROM {quote_ident(name)}").fetchone()
            info.row_count = int(row[0])
        except sqlite3.Error as exc:
            unreadable[name] = str(exc)
        tables[name] = info

    if unreadable:
        first = next(iter(unreadable))
        report.fail(
            "row_counts",
            f"{len(unreadable)} table(s) could not be read: {first}: {unreadable[first]}",
            errors=unreadable,
        )
    total = sum(t.row_count or 0 for t in tables.values())
    if not tables:
        if opts.allow_empty:
            report.warn("tables", "database contains no tables")
        else:
            report.fail("tables", "database contains no tables")
    else:
        report.ok_(
            "tables",
            f"{len(tables)} tables, {total:,} rows",
            row_counts={n: t.row_count for n, t in tables.items()},
        )
    check_expected_tables(report, tables, opts.expect_tables)
    return tables
