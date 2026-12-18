"""Restore a dump into a throwaway MySQL/MariaDB database and inspect the result.

Two kinds of target are supported:

* :class:`LocalClientTarget` — an existing server reached through the ``mysql``
  or ``mariadb`` command-line client. Credentials are passed through a private
  ``--defaults-extra-file`` (mode 0600, in a temp dir), never on the command line.
* :class:`DockerTarget` — a fresh ``mysql:8`` / ``mariadb:11`` (or any
  compatible) container started for this run and removed afterwards.

In both cases the dump is loaded into a randomly named ``bakprobe_tmp_<hex>``
database that is dropped in a ``finally`` block, so it is cleaned up even when
the restore fails. ``USE`` and ``CREATE DATABASE`` lines in the dump are
neutralised so data always lands in the throwaway database.
"""

from __future__ import annotations

import abc
import logging
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import time
import urllib.parse
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from bakprobe.errors import RestoreError, UsageError
from bakprobe.fileio import Compression, iter_chunks, iter_lines, temp_workdir
from bakprobe.manifest import ColumnInfo, TableInfo
from bakprobe.redact import redact, redact_url, register_secret

if TYPE_CHECKING:
    from bakprobe.report import Report
    from bakprobe.sql_static import DumpScan

log = logging.getLogger(__name__)

TEMP_DB_PREFIX = "bakprobe_tmp_"
_DB_LINE_RE = re.compile(
    rb"^\s*(?:USE\s|CREATE\s+(?:DATABASE|SCHEMA)\b|/\*!\d+\s+(?:USE\s|CREATE\s+DATABASE\b))",
    re.I,
)
_COUNT_BATCH = 50


@dataclass
class RestoreConfig:
    mysql_url: str | None = None
    docker_image: str | None = None
    client: str | None = None
    """Path or name of the ``mysql``/``mariadb`` client (local target only)."""
    docker_timeout: float = 180.0
    """Seconds to wait for a Docker server to accept connections."""
    docker_bin: str = "docker"
    allow_multi_database: bool = False

    def __post_init__(self) -> None:
        if self.mysql_url and self.docker_image:
            raise UsageError("use either --mysql-url or --docker, not both")
        if not self.mysql_url and not self.docker_image:
            raise UsageError(
                "restore needs a target: --mysql-url URL (or BAKPROBE_MYSQL_URL) or --docker IMAGE"
            )
        if self.mysql_url:
            MySQLURL.parse(self.mysql_url)  # validate early and register the password

    def __repr__(self) -> str:
        target = redact_url(self.mysql_url) if self.mysql_url else f"docker:{self.docker_image}"
        return f"RestoreConfig(target={target!r})"


@dataclass(frozen=True)
class MySQLURL:
    """Connection settings parsed from ``mysql://user:pass@host:port/?socket=...``."""

    host: str = "127.0.0.1"
    port: int = 3306
    user: str = "root"
    password: str | None = field(default=None, repr=False)
    socket: str | None = None
    ssl_mode: str | None = None

    @classmethod
    def parse(cls, url: str) -> MySQLURL:
        try:
            parts = urllib.parse.urlsplit(url)
            port = parts.port
        except ValueError as exc:
            raise UsageError(f"invalid MySQL URL {redact_url(url)!r}: {redact(str(exc))}") from exc
        if parts.scheme not in ("mysql", "mariadb"):
            raise UsageError(
                f"invalid MySQL URL {redact_url(url)!r}: scheme must be mysql:// or mariadb://"
            )
        password = urllib.parse.unquote(parts.password) if parts.password is not None else None
        register_secret(password)
        query = dict(urllib.parse.parse_qsl(parts.query))
        unknown = set(query) - {"socket", "ssl-mode", "ssl_mode"}
        if unknown:
            raise UsageError(f"unsupported MySQL URL option(s): {', '.join(sorted(unknown))}")
        return cls(
            host=parts.hostname or "127.0.0.1",
            port=port or 3306,
            user=urllib.parse.unquote(parts.username) if parts.username else "root",
            password=password,
            socket=query.get("socket"),
            ssl_mode=query.get("ssl-mode") or query.get("ssl_mode"),
        )

    def describe(self) -> str:
        where = f"socket {self.socket}" if self.socket else f"{self.host}:{self.port}"
        return f"mysql://{self.user}@{where}"

    def option_file(self) -> str:
        """Contents of a ``[client]`` option file holding these settings."""
        lines = ["[client]", f"user={_opt_quote(self.user)}"]
        if self.password is not None:
            lines.append(f"password={_opt_quote(self.password)}")
        if self.socket:
            lines.append(f"socket={_opt_quote(self.socket)}")
        else:
            lines.append(f"host={_opt_quote(self.host)}")
            lines.append(f"port={self.port}")
        if self.ssl_mode:
            lines.append(f"ssl-mode={_opt_quote(self.ssl_mode)}")
        return "\n".join(lines) + "\n"


def _opt_quote(value: str) -> str:
    if "\n" in value or "\r" in value:
        raise UsageError("MySQL connection values must not contain newlines")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def quote_ident(name: str) -> str:
    return "`" + name.replace("`", "``") + "`"


def quote_str(value: str) -> str:
    return "'" + value.replace("\\", "\\\\").replace("'", "''") + "'"


def _unescape_batch(value: str) -> str:
    """Undo the escaping ``mysql --batch`` applies to tabs, newlines and backslashes."""
    if "\\" not in value:
        return value
    out, i = [], 0
    while i < len(value):
        c = value[i]
        if c == "\\" and i + 1 < len(value):
            nxt = value[i + 1]
            out.append({"t": "\t", "n": "\n", "0": "\0", "\\": "\\"}.get(nxt, nxt))
            i += 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _write_private(path: Path, content: str) -> Path:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content)
    return path


class MySQLTarget(abc.ABC):
    """A MySQL-compatible server that SQL can be run against."""

    description: str = "mysql"

    @abc.abstractmethod
    def _client_cmd(self, database: str | None) -> tuple[list[str], dict[str, str] | None]:
        """Command line (and optional extra environment) for the SQL client."""

    def query(self, sql: str, database: str | None = None) -> list[list[str]]:
        cmd, env = self._client_cmd(database)
        try:
            proc = subprocess.run(
                [*cmd, "-e", sql],
                capture_output=True,
                timeout=600,
                env=_merged_env(env),
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RestoreError(redact(f"could not run SQL client: {exc}")) from exc
        if proc.returncode != 0:
            raise RestoreError(_client_error(proc.stderr))
        text = proc.stdout.decode("utf-8", errors="replace")
        return [
            [_unescape_batch(v) for v in line.split("\t")] for line in text.splitlines() if line
        ]

    def load(self, lines: Iterable[bytes], database: str) -> None:
        """Stream SQL into the client connected to ``database``."""
        cmd, env = self._client_cmd(database)
        with tempfile.TemporaryFile() as errf:
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.DEVNULL,
                    stderr=errf,
                    env=_merged_env(env),
                )
            except OSError as exc:
                raise RestoreError(redact(f"could not start SQL client: {exc}")) from exc
            assert proc.stdin is not None
            try:
                buf: list[bytes] = []
                size = 0
                for line in lines:
                    buf.append(line)
                    size += len(line)
                    if size >= 1 << 20:
                        proc.stdin.write(b"".join(buf))
                        buf, size = [], 0
                if buf:
                    proc.stdin.write(b"".join(buf))
                proc.stdin.close()
            except BrokenPipeError:
                pass  # the client exited early; its stderr says why
            except BaseException:
                proc.kill()
                proc.wait()
                raise
            rc = proc.wait()
            if rc != 0:
                errf.seek(0)
                raise RestoreError(_client_error(errf.read()))

    def server_version(self) -> str:
        rows = self.query("SELECT VERSION()")
        return rows[0][0] if rows and rows[0] else "unknown"

    def close(self) -> None:  # noqa: B027 - optional hook
        """Release resources (stop containers, ...)."""

    def __enter__(self) -> MySQLTarget:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def _merged_env(extra: dict[str, str] | None) -> dict[str, str] | None:
    if not extra:
        return None
    env = dict(os.environ)
    env.update(extra)
    return env


def _client_error(stderr: bytes) -> str:
    text = stderr.decode("utf-8", errors="replace").strip()
    lines = [ln for ln in text.splitlines() if "Using a password" not in ln]
    tail = "\n".join(lines[-5:]) or "client exited with an error and no message"
    return redact(tail)


class LocalClientTarget(MySQLTarget):
    """An existing server reached via the ``mysql``/``mariadb`` client binary."""

    def __init__(self, url: MySQLURL, workdir: Path, client: str | None = None) -> None:
        found = shutil.which(client) if client else None
        if client and not found and Path(client).is_file():
            found = client
        if not client:
            found = shutil.which("mysql") or shutil.which("mariadb")
        if not found:
            raise UsageError(
                f"MySQL client {client!r} not found"
                if client
                else "no 'mysql' or 'mariadb' client on PATH; install one, pass "
                "--mysql-client, or use --docker"
            )
        self.client = found
        self.url = url
        self.defaults_file = _write_private(workdir / "client.cnf", url.option_file())
        self.description = url.describe()

    def _client_cmd(self, database: str | None) -> tuple[list[str], dict[str, str] | None]:
        cmd = [
            self.client,
            # Must be the first option for the client to honour it.
            f"--defaults-extra-file={self.defaults_file}",
            "--batch",
            "--skip-column-names",
            "--default-character-set=utf8mb4",
        ]
        if database:
            cmd.append(f"--database={database}")
        return cmd, None


class DockerTarget(MySQLTarget):
    """A throwaway server container, removed on :meth:`close`."""

    CLIENT_CNF = "/tmp/bakprobe-client.cnf"  # noqa: S108 - inside the throwaway container

    def __init__(
        self,
        image: str,
        workdir: Path,
        *,
        timeout: float = 180.0,
        docker_bin: str = "docker",
    ) -> None:
        docker = shutil.which(docker_bin)
        if not docker:
            raise UsageError(f"{docker_bin!r} not found on PATH (needed for --docker)")
        self.docker = docker
        self.image = image
        self.timeout = timeout
        self.name = f"bakprobe-{secrets.token_hex(6)}"
        self.password = secrets.token_urlsafe(24)
        register_secret(self.password)
        self.env_file = _write_private(
            workdir / "docker.env",
            f"MYSQL_ROOT_PASSWORD={self.password}\nMARIADB_ROOT_PASSWORD={self.password}\n",
        )
        self.client = "mysql"
        self.description = f"docker:{image}"
        self._started = False

    def start(self) -> None:
        self._docker(
            "run",
            "-d",
            "--rm",
            "--name",
            self.name,
            "--label",
            "bakprobe=1",
            "--env-file",
            str(self.env_file),
            self.image,
            timeout=600,
        )
        self._started = True
        # The client config is written inside the container from its own
        # environment, so the password never appears on any command line.
        self._docker(
            "exec",
            self.name,
            "sh",
            "-c",
            "umask 077; printf '[client]\\nuser=root\\npassword=%s\\n' "
            f'"$MYSQL_ROOT_PASSWORD" > {self.CLIENT_CNF}',
        )
        self._wait_ready()
        probe = self._docker(
            "exec", self.name, "sh", "-c", "command -v mariadb || command -v mysql", check=False
        )
        found = probe.stdout.decode().strip().splitlines()
        if found:
            self.client = found[0].rsplit("/", 1)[-1]

    def _docker(
        self, *args: str, timeout: float = 60, check: bool = True
    ) -> subprocess.CompletedProcess[bytes]:
        try:
            proc = subprocess.run(
                [self.docker, *args], capture_output=True, timeout=timeout, check=False
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RestoreError(redact(f"docker {args[0]} failed: {exc}")) from exc
        if check and proc.returncode != 0:
            raise RestoreError(
                redact(f"docker {args[0]} failed: {proc.stderr.decode(errors='replace').strip()}")
            )
        return proc

    def _wait_ready(self) -> None:
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            state = (
                self._docker("inspect", "-f", "{{.State.Running}}", self.name, check=False)
                .stdout.decode()
                .strip()
            )
            if state != "true":
                logs = self._docker("logs", "--tail", "20", self.name, check=False)
                raise RestoreError(
                    redact(
                        "database container exited during startup: "
                        + (logs.stderr + logs.stdout).decode(errors="replace").strip()[-800:]
                    )
                )
            logs = self._docker("logs", self.name, check=False)
            text = (logs.stdout + logs.stderr).decode(errors="replace")
            # The entrypoint first runs a temporary init server without networking
            # (port: 0); the real server announces port 3306.
            if "ready for connections" in text and "port: 3306" in text:
                try:
                    self.query("SELECT 1")
                    return
                except RestoreError:
                    pass
            time.sleep(1.0)
        raise RestoreError(f"database container not ready after {self.timeout:g}s")

    def _client_cmd(self, database: str | None) -> tuple[list[str], dict[str, str] | None]:
        cmd = [
            self.docker,
            "exec",
            "-i",
            self.name,
            self.client,
            f"--defaults-extra-file={self.CLIENT_CNF}",
            "--batch",
            "--skip-column-names",
            "--default-character-set=utf8mb4",
        ]
        if database:
            cmd.append(f"--database={database}")
        return cmd, None

    def close(self) -> None:
        if self._started:
            self._docker("rm", "-f", "-v", self.name, check=False)
            self._started = False


def rewrite_database_statements(lines: Iterable[bytes]) -> Iterator[bytes]:
    """Neutralise ``USE db`` / ``CREATE DATABASE`` so the dump loads into our temp DB."""
    for line in lines:
        if _DB_LINE_RE.match(line):
            yield b"-- [bakprobe] removed: " + line.rstrip(b"\r\n")[:200] + b"\n"
        else:
            yield line


def inspect_database(target: MySQLTarget, database: str) -> dict[str, TableInfo]:
    db = quote_str(database)
    names = [
        r[0]
        for r in target.query(
            "SELECT TABLE_NAME FROM information_schema.TABLES "
            f"WHERE TABLE_SCHEMA = {db} AND TABLE_TYPE = 'BASE TABLE' ORDER BY TABLE_NAME"
        )
    ]
    tables = {n: TableInfo(name=n) for n in names}
    for row in target.query(
        "SELECT TABLE_NAME, COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COLUMN_KEY "
        f"FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = {db} "
        "ORDER BY TABLE_NAME, ORDINAL_POSITION"
    ):
        tname, cname, ctype, nullable, key = [*row, "", "", "", "", ""][:5]
        if tname in tables:
            tables[tname].columns.append(
                ColumnInfo(
                    name=cname, type=ctype, nullable=nullable == "YES", primary_key=key == "PRI"
                )
            )
    for i in range(0, len(names), _COUNT_BATCH):
        batch = names[i : i + _COUNT_BATCH]
        sql = " UNION ALL ".join(
            f"SELECT {quote_str(n)}, COUNT(*) FROM {quote_ident(database)}.{quote_ident(n)}"
            for n in batch
        )
        for name, count in target.query(sql):
            tables[name].row_count = int(count)
    return tables


@dataclass
class RestoreResult:
    database: str
    tables: dict[str, TableInfo]
    server_version: str
    target_description: str
    duration_s: float


TargetFactory = Callable[[RestoreConfig, Path], MySQLTarget]


def open_target(config: RestoreConfig, workdir: Path) -> MySQLTarget:
    if config.docker_image:
        docker = DockerTarget(
            config.docker_image,
            workdir,
            timeout=config.docker_timeout,
            docker_bin=config.docker_bin,
        )
        try:
            docker.start()
        except BaseException:
            docker.close()
            raise
        return docker
    assert config.mysql_url is not None
    return LocalClientTarget(MySQLURL.parse(config.mysql_url), workdir, config.client)


def restore_and_inspect(
    path: Path,
    compression: Compression,
    scan: DumpScan,
    config: RestoreConfig,
    report: Report,
    *,
    target_factory: TargetFactory | None = None,
) -> RestoreResult | None:
    """Restore ``path`` into a throwaway database, record checks on ``report``.

    Returns ``None`` if the restore did not succeed (failures are on the report).
    The temporary database is dropped even when loading or inspection fails.
    """
    if len(scan.databases) > 1 and not config.allow_multi_database:
        report.fail(
            "restore",
            f"dump contains {len(scan.databases)} databases ({', '.join(scan.databases)}); "
            "restoring multi-database dumps into one throwaway database is not supported",
        )
        return None

    started = time.monotonic()
    with temp_workdir("bakprobe-mysql-") as work:
        try:
            target = (target_factory or open_target)(config, work)
        except (RestoreError, UsageError) as exc:
            report.fail("restore_target", redact(str(exc)))
            return None
        with target:
            try:
                version = target.server_version()
            except RestoreError as exc:
                report.fail("restore_target", f"cannot connect to {target.description}: {exc}")
                return None
            report.ok_("restore_target", f"{target.description} (server {version})")

            database = TEMP_DB_PREFIX + secrets.token_hex(6)
            try:
                target.query(f"CREATE DATABASE {quote_ident(database)}")
            except RestoreError as exc:
                report.fail("restore", f"cannot create temporary database: {exc}")
                return None
            result: RestoreResult | None = None
            try:
                lines = rewrite_database_statements(iter_lines(iter_chunks(path, compression)))
                target.load(lines, database)
                tables = inspect_database(target, database)
                elapsed = round(time.monotonic() - started, 3)
                report.ok_(
                    "restore",
                    f"loaded into throwaway database in {elapsed:.1f}s: {len(tables)} tables, "
                    f"{sum(t.row_count or 0 for t in tables.values()):,} rows",
                )
                result = RestoreResult(database, tables, version, target.description, elapsed)
            except RestoreError as exc:
                report.fail("restore", f"restore failed: {exc}")
            finally:
                try:
                    target.query(f"DROP DATABASE IF EXISTS {quote_ident(database)}")
                    report.ok_("restore_cleanup", f"dropped temporary database {database}")
                except RestoreError as exc:
                    report.fail(
                        "restore_cleanup",
                        f"could not drop temporary database {database}: {exc}",
                    )
            return result
