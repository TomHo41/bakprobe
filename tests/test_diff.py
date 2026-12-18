from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from pathlib import Path

import pytest

from bakprobe import DiffOptions, Status, diff_manifests, load_manifest, verify_sqlite
from bakprobe.errors import ManifestError
from bakprobe.manifest import ColumnInfo, Manifest, SourceInfo, TableInfo
from conftest import check_of, make_sqlite, status_of


def manifest(
    tables: Mapping[str, tuple[int | None, list[tuple[str, str]]]],
    *,
    sha: str = "a" * 64,
    verified_ok: bool = True,
    checks: dict[str, str] | None = None,
) -> Manifest:
    return Manifest(
        kind="sql",
        engine="mysql",
        source=SourceInfo(path="/b/x.sql", size_bytes=1, sha256=sha, mtime="2026-12-18T00:00:00"),
        tables={
            name: TableInfo(name, rows, [ColumnInfo(c, t) for c, t in cols])
            for name, (rows, cols) in tables.items()
        },
        row_count_source="static",
        verified_ok=verified_ok,
        checks=checks or {},
    )


USERS = [("id", "int"), ("email", "varchar(255)")]
BASE = {"users": (1000, USERS), "orders": (5000, [("id", "int")])}


def test_identical_manifests_pass() -> None:
    report = diff_manifests(manifest(BASE), manifest(BASE, sha="b" * 64))
    assert report.ok
    assert report.extra["schema_changed"] is False


def test_missing_table_fails() -> None:
    current = manifest({"users": BASE["users"]}, sha="b" * 64)
    report = diff_manifests(manifest(BASE), current)
    assert not report.ok
    assert status_of(report, "tables") is Status.FAIL
    assert check_of(report, "tables").details["missing"] == ["orders"]


def test_new_table_is_fine() -> None:
    current = manifest({**BASE, "invoices": (3, [("id", "int")])}, sha="b" * 64)
    report = diff_manifests(manifest(BASE), current)
    assert report.ok
    assert "invoices" in check_of(report, "tables").message


def test_row_count_drop_beyond_threshold_fails() -> None:
    current = manifest({**BASE, "orders": (3000, [("id", "int")])}, sha="b" * 64)  # -40%
    report = diff_manifests(manifest(BASE), current, DiffOptions(max_drop_pct=20))
    assert status_of(report, "row_counts") is Status.FAIL
    drop = check_of(report, "row_counts").details["drops"]["orders"]
    assert drop == {"baseline": 5000, "current": 3000, "drop_pct": 40.0}


def test_row_count_drop_within_threshold_passes() -> None:
    current = manifest({**BASE, "orders": (4500, [("id", "int")])}, sha="b" * 64)  # -10%
    assert diff_manifests(manifest(BASE), current, DiffOptions(max_drop_pct=20)).ok
    assert not diff_manifests(manifest(BASE), current, DiffOptions(max_drop_pct=5)).ok


def test_row_count_drop_to_zero_fails() -> None:
    current = manifest({**BASE, "users": (0, USERS)}, sha="b" * 64)
    assert not diff_manifests(manifest(BASE), current).ok


def test_min_baseline_rows_ignores_small_tables() -> None:
    base = manifest({"tiny": (3, [("id", "int")])})
    current = manifest({"tiny": (1, [("id", "int")])}, sha="b" * 64)
    assert not diff_manifests(base, current).ok
    assert diff_manifests(base, current, DiffOptions(min_baseline_rows=10)).ok


def test_ignored_tables() -> None:
    current = manifest({"users": BASE["users"]}, sha="b" * 64)
    assert diff_manifests(manifest(BASE), current, DiffOptions(ignore_tables=("ord*",))).ok


def test_removed_column_fails_unless_allowed() -> None:
    current = manifest({**BASE, "users": (1000, [("id", "int")])}, sha="b" * 64)
    report = diff_manifests(manifest(BASE), current)
    assert status_of(report, "columns") is Status.FAIL
    assert "users.{email}" in check_of(report, "columns").message
    lenient = diff_manifests(manifest(BASE), current, DiffOptions(allow_schema_changes=True))
    assert lenient.ok
    assert status_of(lenient, "columns") is Status.WARN


def test_retyped_column_fails() -> None:
    current = manifest({**BASE, "users": (1000, [("id", "bigint"), USERS[1]])}, sha="b" * 64)
    report = diff_manifests(manifest(BASE), current)
    assert status_of(report, "columns") is Status.FAIL


def test_int_display_width_is_not_a_change() -> None:
    current = manifest({**BASE, "users": (1000, [("id", "INT(11)"), USERS[1]])}, sha="b" * 64)
    assert diff_manifests(manifest(BASE), current).ok


def test_added_column_warns() -> None:
    current = manifest({**BASE, "users": (1000, [*USERS, ("phone", "text")])}, sha="b" * 64)
    report = diff_manifests(manifest(BASE), current)
    assert report.ok
    assert status_of(report, "columns") is Status.WARN


def test_current_backup_failed_verification() -> None:
    current = manifest(BASE, sha="b" * 64, verified_ok=False, checks={"checksum": "fail"})
    report = diff_manifests(manifest(BASE), current)
    assert status_of(report, "current_verification") is Status.FAIL
    assert "checksum" in check_of(report, "current_verification").message


def test_same_file_twice_warns() -> None:
    report = diff_manifests(manifest(BASE), manifest(BASE))
    assert status_of(report, "same_file") is Status.WARN


def test_manifest_round_trip_and_tamper_detection(tmp_path: Path) -> None:
    path = manifest(BASE).save(tmp_path / "m.json")
    loaded = load_manifest(path)
    assert loaded.integrity_ok
    assert loaded.manifest.tables["orders"].row_count == 5000

    data = json.loads(path.read_text())
    data["tables"]["orders"]["row_count"] = 9_999_999
    path.write_text(json.dumps(data))
    tampered = load_manifest(path)
    assert not tampered.integrity_ok

    report = diff_manifests(tampered, manifest(BASE, sha="b" * 64))
    assert status_of(report, "baseline_manifest") is Status.FAIL


def test_unreadable_manifests_raise(tmp_path: Path) -> None:
    with pytest.raises(ManifestError):
        load_manifest(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(ManifestError):
        load_manifest(bad)
    wrong = tmp_path / "wrong.json"
    wrong.write_text('{"format": 99}')
    with pytest.raises(ManifestError):
        load_manifest(wrong)


def test_sqlite_missing_table_regression_end_to_end(tmp_path: Path) -> None:
    from conftest import check_of

    base_db = make_sqlite(tmp_path / "day1.db")
    cur_db = make_sqlite(tmp_path / "day2.db")
    conn = sqlite3.connect(cur_db)
    conn.execute("DROP TABLE settings")
    conn.commit()
    conn.close()

    base = verify_sqlite(base_db).manifest
    cur = verify_sqlite(cur_db).manifest
    assert base is not None
    assert cur is not None
    report = diff_manifests(base, cur)
    assert not report.ok
    assert check_of(report, "tables").details["missing"] == ["settings"]
