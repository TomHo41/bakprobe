from __future__ import annotations

import gzip
from pathlib import Path

import pytest
import zstandard

from bakprobe import SqlOptions, Status, verify_sql_dump
from bakprobe.sql_static import scan_lines
from conftest import SHOP_ROWS, check_of, status_of


def test_healthy_dump_passes(shop_dump: Path) -> None:
    report = verify_sql_dump(shop_dump)
    assert report.ok, report.failures
    for name in ("not_empty", "header", "statements", "markers", "footer", "tables"):
        assert status_of(report, name) is Status.PASS
    m = report.manifest
    assert m is not None
    assert m.row_count_source == "static"
    assert {n: t.row_count for n, t in m.tables.items()} == SHOP_ROWS
    assert [(c.name, c.type) for c in m.tables["customers"].columns] == [
        ("id", "int unsigned"),
        ("email", "varchar(255)"),
        ("name", "varchar(100)"),
        ("tier", "enum('free','pro','team')"),
        ("created_at", "datetime"),
    ]
    assert m.tables["customers"].columns[1].nullable is False
    assert m.tables["customers"].columns[2].nullable is True
    assert m.extra["dump_tool"] == "mysqldump"
    assert m.extra["server_version"] == "8.0.36"
    assert m.extra["views"] == ["order_totals"]
    assert m.extra["databases"] == ["shop"]


def test_gzip_dump_passes(shop_dump: Path, tmp_path: Path) -> None:
    gz = tmp_path / "shop.sql.gz"
    gz.write_bytes(gzip.compress(shop_dump.read_bytes()))
    report = verify_sql_dump(gz)
    assert report.ok, report.failures
    assert status_of(report, "decompress") is Status.PASS
    assert report.manifest is not None
    assert report.manifest.total_rows == sum(SHOP_ROWS.values())


def test_zstd_dump_passes(shop_dump: Path, tmp_path: Path) -> None:
    zst = tmp_path / "shop.sql.zst"
    zst.write_bytes(zstandard.ZstdCompressor().compress(shop_dump.read_bytes()))
    report = verify_sql_dump(zst)
    assert report.ok, report.failures


def test_truncated_zstd_dump_fails(shop_dump: Path, tmp_path: Path) -> None:
    zst = tmp_path / "shop.sql.zst"
    data = zstandard.ZstdCompressor().compress(shop_dump.read_bytes())
    zst.write_bytes(data[: len(data) // 2])
    report = verify_sql_dump(zst)
    assert status_of(report, "decompress") is Status.FAIL


def test_truncated_gzip_dump_fails(shop_dump: Path, tmp_path: Path) -> None:
    gz = tmp_path / "shop.sql.gz"
    data = gzip.compress(shop_dump.read_bytes())
    gz.write_bytes(data[: int(len(data) * 0.6)])

    report = verify_sql_dump(gz)

    assert not report.ok
    assert status_of(report, "decompress") is Status.FAIL
    assert "truncated" in check_of(report, "decompress").message
    assert status_of(report, "footer") is Status.FAIL


def test_truncated_gzip_reports_cut_statement(shop_dump: Path, tmp_path: Path) -> None:
    gz = tmp_path / "shop.sql.gz"
    data = gzip.compress(shop_dump.read_bytes())
    for fraction in (0.3, 0.55, 0.8):
        gz.write_bytes(data[: int(len(data) * fraction)])
        report = verify_sql_dump(gz)
        assert status_of(report, "decompress") is Status.FAIL
        # The partial last line is scanned too, so a cut statement is reported.
        assert status_of(report, "footer") is Status.FAIL


def test_dump_cut_inside_insert(shop_dump: Path) -> None:
    text = shop_dump.read_bytes()
    cut = text.index(b"Cy),(trap") + 4
    shop_dump.write_bytes(text[:cut])

    report = verify_sql_dump(shop_dump)

    assert not report.ok
    msg = check_of(report, "statements").message
    assert "truncated" in msg
    assert "customers" in msg
    assert "string literal" in msg


def test_dump_cut_between_statements_misses_footer(shop_dump: Path) -> None:
    text = shop_dump.read_bytes()
    cut = text.index(b"-- Table structure for table `orders`")
    shop_dump.write_bytes(text[:cut])

    report = verify_sql_dump(shop_dump)
    assert status_of(report, "statements") is Status.PASS
    assert status_of(report, "footer") is Status.FAIL
    assert not report.ok

    lenient = verify_sql_dump(shop_dump, SqlOptions(require_footer=False))
    assert lenient.ok
    assert status_of(lenient, "footer") is Status.WARN


def test_missing_table_detected_by_expect_table(shop_dump: Path) -> None:
    report = verify_sql_dump(shop_dump, SqlOptions(expect_tables=("customers", "invoices")))
    assert status_of(report, "expected_tables") is Status.FAIL


def test_tool_error_output_in_dump(shop_dump: Path) -> None:
    text = shop_dump.read_bytes()
    polluted = (
        b"mysqldump: [Warning] Using a password on the command line interface can be insecure.\n"
        + text.replace(
            b"-- Dump completed",
            b"mysqldump: Got error: 2013: Lost connection to MySQL server during query\n"
            b"-- Dump completed",
        )
    )
    shop_dump.write_bytes(polluted)
    report = verify_sql_dump(shop_dump)
    assert status_of(report, "error_output") is Status.FAIL
    assert len(check_of(report, "error_output").details["lines"]) == 2


def test_unbalanced_lock_markers(shop_dump: Path) -> None:
    text = shop_dump.read_bytes()
    shop_dump.write_bytes(text.replace(b"UNLOCK TABLES;\n", b"", 1))
    report = verify_sql_dump(shop_dump)
    assert status_of(report, "markers") is Status.FAIL


def test_unreset_delimiter(shop_dump: Path) -> None:
    text = shop_dump.read_bytes()
    shop_dump.write_bytes(text.replace(b"DELIMITER ;\n", b"", 1))
    report = verify_sql_dump(shop_dump)
    assert status_of(report, "markers") is Status.FAIL


def test_empty_and_comment_only_dumps(tmp_path: Path) -> None:
    empty = tmp_path / "empty.sql"
    empty.touch()
    assert status_of(verify_sql_dump(empty), "size") is Status.FAIL

    comments = tmp_path / "comments.sql"
    comments.write_text("-- MySQL dump 10.13  Distrib 8.0.36\n--\n\n-- Dump completed on x\n")
    report = verify_sql_dump(comments)
    assert status_of(report, "not_empty") is Status.FAIL


def test_empty_gzip_dump(tmp_path: Path) -> None:
    gz = tmp_path / "empty.sql.gz"
    gz.write_bytes(gzip.compress(b""))
    report = verify_sql_dump(gz)
    assert not report.ok
    assert status_of(report, "not_empty") is Status.FAIL


def test_double_compressed_dump_is_binary(shop_dump: Path, tmp_path: Path) -> None:
    gz = tmp_path / "shop.sql.gz"
    gz.write_bytes(gzip.compress(gzip.compress(shop_dump.read_bytes())))
    report = verify_sql_dump(gz)
    assert status_of(report, "sql_text") is Status.FAIL


def test_schema_only_dump_has_zero_rows(shop_dump: Path) -> None:
    lines = [
        ln
        for ln in shop_dump.read_bytes().splitlines(keepends=True)
        if not ln.startswith(b"INSERT INTO")
    ]
    shop_dump.write_bytes(b"".join(lines))
    report = verify_sql_dump(shop_dump)
    assert report.ok
    assert report.manifest is not None
    assert report.manifest.total_rows == 0


def test_no_row_count_mode(shop_dump: Path) -> None:
    report = verify_sql_dump(shop_dump, SqlOptions(count_rows=False))
    assert report.ok
    assert report.manifest is not None
    assert report.manifest.row_count_source == "none"
    assert all(t.row_count is None for t in report.manifest.tables.values())


@pytest.mark.parametrize(
    ("sql", "rows"),
    [
        (b"INSERT INTO `t` VALUES (1,'a'),(2,'b');\n", 2),
        (b"INSERT INTO `t` VALUES (1,'it''s'),(2,'),(');\n", 2),
        (b"INSERT INTO `t` VALUES (1,'back\\\\slash\\''),(2,\"dq ) (\");\n", 2),
        (b"INSERT INTO `t` (`a`, `b`) VALUES (1,'x'),(2,'y'),(3,'z');\n", 3),
        (b"INSERT IGNORE INTO `t` VALUES (1,POINT(1,2)),(2,POINT(3,4));\n", 2),
        (b"INSERT INTO `t` VALUES\n(1,'a'),\n(2,'multi\nline'),\n(3,'c');\n", 3),
        (b"REPLACE INTO t VALUES (1),(2),(3),(4);\n", 4),
    ],
)
def test_row_counting(sql: bytes, rows: int) -> None:
    scan = scan_lines(
        [b"CREATE TABLE `t` (\n", b"  `a` int\n", b");\n", *sql.splitlines(keepends=True)]
    )
    assert scan.unterminated is None
    assert scan.tables["t"].rows == rows


def test_insert_without_create_warns() -> None:
    scan = scan_lines([b"INSERT INTO `ghost` VALUES (1);\n"])
    assert scan.insert_only_tables == ["ghost"]


def test_mariadb_header_and_sandbox_line(tmp_path: Path) -> None:
    dump = tmp_path / "maria.sql"
    dump.write_text(
        "/*M!999999\\- enable the sandbox mode */ \n"
        "-- MariaDB dump 10.19-11.4.2-MariaDB, for debian-linux-gnu (x86_64)\n"
        "CREATE TABLE `a` (\n  `id` int(11) NOT NULL\n) ENGINE=InnoDB;\n"
        "INSERT INTO `a` VALUES (1),(2);\n"
        "-- Dump completed on 2026-12-18  2:00:01\n"
    )
    report = verify_sql_dump(dump)
    assert report.ok, report.failures
    assert report.manifest is not None
    assert report.manifest.extra["dump_tool"] == "mariadb-dump"
    assert report.manifest.tables["a"].row_count == 2
