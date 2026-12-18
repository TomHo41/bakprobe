"""Restore orchestration, tested against an in-memory fake server.

A real-server integration test lives at the bottom and runs only when
BAKPROBE_TEST_MYSQL_URL is set (CI provides a MySQL service container).
"""

from __future__ import annotations

import os
import sys
from collections.abc import Callable, Iterable
from pathlib import Path

import pytest

from bakprobe import SqlOptions, Status, verify_sql_dump
from bakprobe.errors import RestoreError, UsageError
from bakprobe.mysql_restore import (
    TEMP_DB_PREFIX,
    LocalClientTarget,
    MySQLTarget,
    MySQLURL,
    RestoreConfig,
    restore_and_inspect,
    rewrite_database_statements,
)
from bakprobe.report import Report
from bakprobe.sql_static import scan_lines
from conftest import SHOP_ROWS, check_of


class FakeServer(MySQLTarget):
    """Records SQL; answers information_schema queries from a canned table set."""

    description = "fake://server"

    def __init__(
        self,
        tables: dict[str, int] | None = None,
        *,
        fail_load: str | None = None,
    ) -> None:
        self.tables = dict(SHOP_ROWS if tables is None else tables)
        self.fail_load = fail_load
        self.queries: list[str] = []
        self.loaded: list[bytes] = []
        self.databases: set[str] = set()
        self.closed = False

    def _client_cmd(self, database: str | None) -> tuple[list[str], dict[str, str] | None]:
        raise AssertionError("not used")

    def query(self, sql: str, database: str | None = None) -> list[list[str]]:
        self.queries.append(sql)
        if sql == "SELECT VERSION()":
            return [["8.0.36-fake"]]
        if sql.startswith("CREATE DATABASE"):
            self.databases.add(sql.split("`")[1])
            return []
        if sql.startswith("DROP DATABASE"):
            self.databases.discard(sql.split("`")[1])
            return []
        if "information_schema.TABLES" in sql:
            return [[t] for t in sorted(self.tables)]
        if "information_schema.COLUMNS" in sql:
            return [[t, "id", "int unsigned", "NO", "PRI"] for t in sorted(self.tables)]
        if "COUNT(*)" in sql:
            return [[t, str(n)] for t, n in sorted(self.tables.items()) if f"'{t}'" in sql]
        raise AssertionError(f"unexpected SQL: {sql}")

    def load(self, lines: Iterable[bytes], database: str) -> None:
        assert database in self.databases
        self.loaded.extend(lines)
        if self.fail_load:
            raise RestoreError(self.fail_load)

    def close(self) -> None:
        self.closed = True


VerifyWith = Callable[[Path, "FakeServer"], Report]


@pytest.fixture
def verify_with(monkeypatch: pytest.MonkeyPatch) -> VerifyWith:
    def run(dump: Path, server: FakeServer) -> Report:
        monkeypatch.setattr("bakprobe.mysql_restore.open_target", lambda config, workdir: server)
        return verify_sql_dump(dump, SqlOptions(restore=RestoreConfig(docker_image="mysql:8")))

    return run


def test_restore_success_uses_restored_counts(shop_dump: Path, verify_with: VerifyWith) -> None:
    server = FakeServer()
    report = verify_with(shop_dump, server)

    assert report.ok, report.failures
    for name in ("restore_target", "restore", "restore_row_match", "restore_cleanup"):
        assert check_of(report, name).status is Status.PASS
    assert report.manifest is not None
    assert report.manifest.row_count_source == "restore"
    assert report.manifest.tables["orders"].row_count == 5
    # The throwaway database was created, used and dropped.
    created = [q for q in server.queries if q.startswith("CREATE DATABASE")]
    assert len(created) == 1
    assert TEMP_DB_PREFIX in created[0]
    assert server.databases == set()
    assert server.closed


def test_restore_rewrites_use_and_create_database(shop_dump: Path, verify_with: VerifyWith) -> None:
    server = FakeServer()
    verify_with(shop_dump, server)
    loaded = b"".join(server.loaded)
    assert b"\nUSE `shop`;" not in loaded
    assert b"\nCREATE DATABASE" not in loaded
    assert b"-- [bakprobe] removed: USE `shop`;" in loaded
    assert b"INSERT INTO `orders`" in loaded


def test_temp_database_dropped_when_restore_fails(shop_dump: Path, verify_with: VerifyWith) -> None:
    server = FakeServer(fail_load="ERROR 1064 (42000) at line 12: You have an error")
    report = verify_with(shop_dump, server)

    assert not report.ok
    assert check_of(report, "restore").status is Status.FAIL
    assert "ERROR 1064" in check_of(report, "restore").message
    assert check_of(report, "restore_cleanup").status is Status.PASS
    assert server.databases == set()
    assert any(q.startswith("DROP DATABASE") for q in server.queries)
    assert server.closed


def test_restored_counts_must_match_dump(shop_dump: Path, verify_with: VerifyWith) -> None:
    server = FakeServer({**SHOP_ROWS, "orders": 3})
    report = verify_with(shop_dump, server)
    check = report.get("restore_row_match")
    assert check is not None
    assert check.status is Status.FAIL
    assert check.details["mismatches"]["orders"] == {"dump_rows": 5, "restored_rows": 3}


def test_restore_skipped_when_static_checks_fail(shop_dump: Path, verify_with: VerifyWith) -> None:
    shop_dump.write_bytes(shop_dump.read_bytes()[:2000])
    server = FakeServer()
    report = verify_with(shop_dump, server)
    assert check_of(report, "restore").status is Status.SKIP
    assert server.queries == []


def test_multi_database_dump_refused() -> None:
    scan = scan_lines([b"USE `a`;\n", b"CREATE TABLE `t` (`x` int);\n", b"USE `b`;\n"])
    report = Report(kind="sql", target="x")
    result = restore_and_inspect(
        Path("unused"),
        "none",
        scan,
        RestoreConfig(docker_image="mysql:8"),
        report,
        target_factory=lambda c, w: pytest.fail("must not connect"),
    )
    assert result is None
    assert check_of(report, "restore").status is Status.FAIL


def test_rewrite_database_statements() -> None:
    out = list(
        rewrite_database_statements(
            [
                b"CREATE DATABASE /*!32312 IF NOT EXISTS*/ `shop`;\n",
                b"USE `shop`;\n",
                b"INSERT INTO `t` VALUES ('USE `x`;');\n",
            ]
        )
    )
    assert out[0].startswith(b"-- [bakprobe] removed")
    assert out[1].startswith(b"-- [bakprobe] removed")
    assert out[2] == b"INSERT INTO `t` VALUES ('USE `x`;');\n"


def test_mysql_url_parsing() -> None:
    url = MySQLURL.parse("mysql://backup%40ops:p%40ss%3Aw0rd@db.internal:3307/?ssl-mode=REQUIRED")
    assert url.user == "backup@ops"
    assert url.password == "p@ss:w0rd"
    assert url.host == "db.internal"
    assert url.port == 3307
    assert url.ssl_mode == "REQUIRED"
    assert "p@ss:w0rd" not in repr(url)
    assert url.describe() == "mysql://backup@ops@db.internal:3307"

    sock = MySQLURL.parse("mariadb://root@localhost/?socket=/run/mysqld/mysqld.sock")
    assert "socket=" in sock.option_file()
    assert "host=" not in sock.option_file()


@pytest.mark.parametrize(
    "bad", ["postgres://u:p@h/db", "mysql://u:p@h:notaport/", "mysql://h/?compress=1"]
)
def test_mysql_url_rejects_bad_input(bad: str) -> None:
    with pytest.raises(UsageError) as exc:
        MySQLURL.parse(bad)
    assert ":p@" not in str(exc.value)


def test_option_file_quotes_password() -> None:
    url = MySQLURL.parse("mysql://u:we%22ird%5Cpw@h/")
    assert 'password="we\\"ird\\\\pw"' in url.option_file()


def test_local_client_keeps_password_off_command_line(tmp_path: Path) -> None:
    secret = "Sup3r-Secret-PW"
    url = MySQLURL.parse(f"mysql://bak:{secret}@127.0.0.1:3306/")
    # Any existing file works as a stand-in client binary for command construction.
    target = LocalClientTarget(url, tmp_path, client=sys.executable)
    cmd, env = target._client_cmd("bakprobe_tmp_x")

    assert secret not in " ".join(cmd)
    assert env is None
    assert cmd[1].startswith("--defaults-extra-file=")
    assert secret in target.defaults_file.read_text()
    if os.name == "posix":
        assert target.defaults_file.stat().st_mode & 0o077 == 0


def test_restore_config_validation() -> None:
    with pytest.raises(UsageError):
        RestoreConfig()
    with pytest.raises(UsageError):
        RestoreConfig(mysql_url="mysql://u:p@h/", docker_image="mysql:8")
    cfg = RestoreConfig(mysql_url="mysql://u:HiddenPass1@h/")
    assert "HiddenPass1" not in repr(cfg)


@pytest.mark.mysql
@pytest.mark.skipif(
    not os.environ.get("BAKPROBE_TEST_MYSQL_URL"), reason="BAKPROBE_TEST_MYSQL_URL not set"
)
def test_real_server_restore(shop_dump: Path) -> None:
    report = verify_sql_dump(
        shop_dump,
        SqlOptions(restore=RestoreConfig(mysql_url=os.environ["BAKPROBE_TEST_MYSQL_URL"])),
    )
    assert report.ok, [c.to_dict() for c in report.failures]
    assert report.manifest is not None
    assert report.manifest.row_count_source == "restore"
    assert {n: t.row_count for n, t in report.manifest.tables.items()} == SHOP_ROWS
    customers = {c.name: c.type for c in report.manifest.tables["customers"].columns}
    assert customers["tier"] == "enum('free','pro','team')"


def test_docker_target_lifecycle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Drive DockerTarget against a fake `docker` binary and check what it runs."""
    import subprocess

    from bakprobe.mysql_restore import DockerTarget

    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        calls.append(cmd)
        sub = cmd[1]
        out = b""
        if sub == "inspect":
            out = b"true\n"
        elif sub == "logs":
            out = b"mysqld: ready for connections. Version: '8.4.3'  port: 3306\n"
        elif sub == "exec" and "command -v" in cmd[-1]:
            out = b"/usr/bin/mysql\n"
        elif sub == "exec" and cmd[-2] == "-e":
            out = b"8.4.3\n" if "VERSION" in cmd[-1] else b"1\n"
        return subprocess.CompletedProcess(cmd, 0, out, b"")

    monkeypatch.setattr("bakprobe.mysql_restore.shutil.which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr("bakprobe.mysql_restore.subprocess.run", fake_run)

    target = DockerTarget("mysql:8.4", tmp_path, timeout=5)
    with target:
        target.start()
        assert target.server_version() == "8.4.3"
    run = next(c for c in calls if c[1] == "run")
    assert "--env-file" in run
    assert run[-1] == "mysql:8.4"
    assert calls[-1][1:4] == ["rm", "-f", "-v"]
    assert all(target.password not in " ".join(c) for c in calls)
    assert target.password in (tmp_path / "docker.env").read_text()
    query = next(c for c in calls if c[1] == "exec" and c[-2] == "-e")
    assert f"--defaults-extra-file={DockerTarget.CLIENT_CNF}" in query
