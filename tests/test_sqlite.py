from __future__ import annotations

import hashlib
import shutil
import sqlite3
from pathlib import Path

import pytest
import zstandard

from bakprobe import SqliteOptions, Status, verify_sqlite
from bakprobe.sqlite_check import SnapshotMode
from conftest import age_file, check_of, gzip_file, make_sqlite, status_of


def _fingerprint(path: Path) -> tuple[str, float, int]:
    st = path.stat()
    return hashlib.sha256(path.read_bytes()).hexdigest(), st.st_mtime, st.st_size


@pytest.mark.parametrize("snapshot", ["auto", "backup-api", "copy"])
def test_healthy_database_passes(healthy_db: Path, snapshot: SnapshotMode) -> None:
    report = verify_sqlite(healthy_db, SqliteOptions(snapshot=snapshot))

    assert report.ok, report.failures
    assert status_of(report, "integrity_check") is Status.PASS
    assert status_of(report, "foreign_key_check") is Status.PASS
    m = report.manifest
    assert m is not None
    assert {n: t.row_count for n, t in m.tables.items()} == {
        "orders": 100,
        "settings": 1,
        "users": 50,
    }
    assert [c.name for c in m.tables["users"].columns] == ["id", "email", "bio"]
    assert m.source.sha256 == hashlib.sha256(healthy_db.read_bytes()).hexdigest()
    assert m.source.size_bytes == healthy_db.stat().st_size
    assert len(m.schema_hash) == 64
    assert m.verified_ok is True
    assert m.checks["integrity_check"] == "pass"


def test_backup_api_used_for_plain_files(healthy_db: Path) -> None:
    report = verify_sqlite(healthy_db)
    snapshot = report.get("snapshot")
    assert snapshot is not None
    assert "online backup API" in snapshot.message


def test_source_file_is_never_modified(healthy_db: Path) -> None:
    before = _fingerprint(healthy_db)
    siblings_before = sorted(p.name for p in healthy_db.parent.iterdir())

    verify_sqlite(healthy_db)

    assert _fingerprint(healthy_db) == before
    # No -journal / -wal / -shm files appear next to the source.
    assert sorted(p.name for p in healthy_db.parent.iterdir()) == siblings_before


def test_gzip_compressed_database(healthy_db: Path, tmp_path: Path) -> None:
    gz = gzip_file(healthy_db, tmp_path / "app.db.gz")
    report = verify_sqlite(gz)
    assert report.ok, report.failures
    assert status_of(report, "decompress") is Status.PASS
    assert report.manifest is not None
    assert report.manifest.source.compression == "gzip"
    assert report.manifest.tables["users"].row_count == 50


def test_zstd_compressed_database(healthy_db: Path, tmp_path: Path) -> None:
    zst = tmp_path / "app.db.zst"
    zst.write_bytes(zstandard.ZstdCompressor().compress(healthy_db.read_bytes()))
    report = verify_sqlite(zst)
    assert report.ok, report.failures
    assert report.manifest is not None
    assert report.manifest.source.compression == "zstd"


def test_truncated_gzip_database_fails(healthy_db: Path, tmp_path: Path) -> None:
    gz = gzip_file(healthy_db, tmp_path / "app.db.gz")
    data = gz.read_bytes()
    gz.write_bytes(data[: len(data) // 2])
    report = verify_sqlite(gz)
    assert not report.ok
    assert status_of(report, "decompress") is Status.FAIL
    assert "truncated" in check_of(report, "decompress").message


@pytest.mark.parametrize("snapshot", ["auto", "copy"])
def test_corrupted_pages_fail_integrity_check(tmp_path: Path, snapshot: SnapshotMode) -> None:
    db = make_sqlite(tmp_path / "corrupt.db", rows=200)
    raw = bytearray(db.read_bytes())
    page = 1024
    # Smash the middle of the file (b-tree pages), leaving the header intact.
    start = (len(raw) // page // 2) * page
    raw[start : start + 3 * page] = b"\xde\xad\xbe\xef" * (3 * page // 4)
    db.write_bytes(bytes(raw))

    report = verify_sqlite(db, SqliteOptions(snapshot=snapshot))

    assert not report.ok
    failed = {c.name for c in report.failures}
    assert failed & {"integrity_check", "row_counts", "tables", "foreign_key_check"}


def test_truncated_database_file_fails(tmp_path: Path) -> None:
    db = make_sqlite(tmp_path / "short.db", rows=200)
    raw = db.read_bytes()
    db.write_bytes(raw[: len(raw) // 3])
    report = verify_sqlite(db)
    assert not report.ok


def test_garbage_file_fails_header_check(tmp_path: Path) -> None:
    bogus = tmp_path / "app.db"
    bogus.write_bytes(b"<html>502 Bad Gateway</html>\n" * 20)
    report = verify_sqlite(bogus)
    assert not report.ok
    assert status_of(report, "sqlite_header") is Status.FAIL


def test_missing_file_fails(tmp_path: Path) -> None:
    report = verify_sqlite(tmp_path / "nope.db")
    assert not report.ok
    assert status_of(report, "exists") is Status.FAIL
    assert report.manifest is None


def test_empty_file_fails(tmp_path: Path) -> None:
    empty = tmp_path / "empty.db"
    empty.touch()
    report = verify_sqlite(empty)
    assert status_of(report, "size") is Status.FAIL


def test_database_without_tables(tmp_path: Path) -> None:
    db = tmp_path / "blank.db"
    sqlite3.connect(db).close()
    # A zero-byte file is what sqlite3.connect leaves behind; give it a real header.
    conn = sqlite3.connect(db)
    conn.execute("PRAGMA user_version = 1")
    conn.close()

    assert status_of(verify_sqlite(db), "tables") is Status.FAIL
    allowed = verify_sqlite(db, SqliteOptions(allow_empty=True))
    assert allowed.ok
    assert status_of(allowed, "tables") is Status.WARN


def test_foreign_key_violations(tmp_path: Path) -> None:
    db = make_sqlite(tmp_path / "fk.db", fk_violation=True)
    report = verify_sqlite(db)
    assert status_of(report, "foreign_key_check") is Status.FAIL
    lenient = verify_sqlite(db, SqliteOptions(allow_fk_violations=True))
    assert lenient.ok
    assert status_of(lenient, "foreign_key_check") is Status.WARN


def test_expected_tables(healthy_db: Path) -> None:
    report = verify_sqlite(healthy_db, SqliteOptions(expect_tables=("users", "invoices")))
    assert status_of(report, "expected_tables") is Status.FAIL
    assert "invoices" in check_of(report, "expected_tables").message


def test_checksum_sidecar(healthy_db: Path) -> None:
    digest = hashlib.sha256(healthy_db.read_bytes()).hexdigest()
    sidecar = healthy_db.with_name(healthy_db.name + ".sha256")
    sidecar.write_text(f"{digest}  {healthy_db.name}\n")
    assert status_of(verify_sqlite(healthy_db), "checksum") is Status.PASS

    sidecar.write_text("0" * 64 + f"  {healthy_db.name}\n")
    report = verify_sqlite(healthy_db)
    assert status_of(report, "checksum") is Status.FAIL
    assert not report.ok


def test_explicit_checksum_mismatch(healthy_db: Path) -> None:
    report = verify_sqlite(healthy_db, SqliteOptions(expected_sha256="f" * 64))
    assert status_of(report, "checksum") is Status.FAIL


def test_stale_backup_fails_freshness(healthy_db: Path) -> None:
    age_file(healthy_db, 30)
    stale = verify_sqlite(healthy_db, SqliteOptions(max_age_hours=24))
    assert status_of(stale, "freshness") is Status.FAIL
    assert not stale.ok
    fresh = verify_sqlite(healthy_db, SqliteOptions(max_age_hours=48))
    assert status_of(fresh, "freshness") is Status.PASS


def test_wal_mode_database(tmp_path: Path) -> None:
    db = make_sqlite(tmp_path / "wal.db")
    conn = sqlite3.connect(db)
    conn.execute("PRAGMA journal_mode = WAL")
    conn.close()
    copy = tmp_path / "copy" / "wal.db"
    copy.parent.mkdir()
    shutil.copyfile(db, copy)
    report = verify_sqlite(copy)
    assert report.ok, report.failures
