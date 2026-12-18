from __future__ import annotations

import gzip
import os
import sqlite3
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from bakprobe.redact import REDACTOR
from bakprobe.report import Check, Report, Status

FIXTURES = Path(__file__).parent / "fixtures"

# Expected content of fixtures/shop_mysqldump.sql
SHOP_ROWS = {"audit_log": 0, "customers": 4, "orders": 5}


def check_of(report: Report, name: str) -> Check:
    check = report.get(name)
    assert check is not None, f"check {name!r} missing: {[c.name for c in report.checks]}"
    return check


def status_of(report: Report, name: str) -> Status:
    return check_of(report, name).status


@pytest.fixture(autouse=True)
def _reset_redactor() -> Iterator[None]:
    yield
    REDACTOR.clear()


def make_sqlite(path: Path, *, rows: int = 50, fk_violation: bool = False) -> Path:
    """A small but multi-page database with an enforced-by-schema foreign key."""
    conn = sqlite3.connect(path)
    try:
        conn.executescript(
            """
            PRAGMA page_size = 1024;
            CREATE TABLE users (
                id INTEGER PRIMARY KEY,
                email TEXT NOT NULL UNIQUE,
                bio TEXT
            );
            CREATE TABLE orders (
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id),
                amount REAL NOT NULL
            );
            CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
            CREATE INDEX orders_user ON orders(user_id);
            """
        )
        conn.executemany(
            "INSERT INTO users (id, email, bio) VALUES (?, ?, ?)",
            [(i, f"user{i}@example.com", "x" * 200) for i in range(1, rows + 1)],
        )
        conn.executemany(
            "INSERT INTO orders (user_id, amount) VALUES (?, ?)",
            [((i % rows) + 1, i * 1.5) for i in range(rows * 2)],
        )
        conn.execute("INSERT INTO settings VALUES ('theme', 'dark')")
        if fk_violation:
            conn.execute("INSERT INTO orders (user_id, amount) VALUES (99999, 1.0)")
        conn.commit()
    finally:
        conn.close()
    return path


def gzip_file(src: Path, dst: Path) -> Path:
    with open(src, "rb") as fin, gzip.open(dst, "wb") as fout:
        fout.write(fin.read())
    return dst


def age_file(path: Path, hours: float) -> None:
    t = time.time() - hours * 3600
    os.utime(path, (t, t))


@pytest.fixture
def healthy_db(tmp_path: Path) -> Path:
    return make_sqlite(tmp_path / "app.db")


@pytest.fixture
def shop_dump(tmp_path: Path) -> Path:
    dst = tmp_path / "shop.sql"
    dst.write_bytes((FIXTURES / "shop_mysqldump.sql").read_bytes())
    return dst
