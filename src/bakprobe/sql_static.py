"""Static, streaming analysis of mysqldump / mariadb-dump SQL files.

The scanner reads the (decompressed) dump once, line by line, as bytes, and
tracks just enough state to answer deterministic questions:

* Is every statement terminated?  A dump cut off mid-``INSERT`` is not.
* Are paired markers balanced (``LOCK``/``UNLOCK TABLES``, ``DISABLE``/``ENABLE
  KEYS``, ``DELIMITER`` reset)?
* Is the ``-- Dump completed`` footer present and last?
* Did the dump tool's stderr get mixed into the file (``mysqldump: Got error``)?
* Which tables were created, with which columns, and how many rows do the
  ``INSERT`` statements contain?

Row counting understands MySQL string literals (quotes, backslash escapes,
doubled quotes), so a ``'),('`` inside a value is not mistaken for a row break.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

from bakprobe.common import check_expected_tables, check_source
from bakprobe.errors import DecompressionError
from bakprobe.fileio import Compression, iter_chunks, iter_lines
from bakprobe.manifest import ColumnInfo, Manifest, TableInfo
from bakprobe.report import Report, human_bytes

if TYPE_CHECKING:
    from bakprobe.mysql_restore import RestoreConfig

_IDENT = rb"(?:`(?:[^`]|``)+`|\"(?:[^\"]|\"\")+\"|[\w$]+)"
_QUALIFIED = rb"(?:" + _IDENT + rb"\s*\.\s*)?(" + _IDENT + rb")"

_HEADER_RE = re.compile(rb"^-- (MySQL|MariaDB) dump (\S+)(?:\s+Distrib (\S+?),?)?(?:\s|$)")
_FOOTER_RE = re.compile(rb"^-- Dump completed(?: on (.+?))?\s*$")
_CREATE_TABLE_RE = re.compile(rb"^CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?" + _QUALIFIED, re.I)
_INSERT_RE = re.compile(
    rb"^(?:INSERT|REPLACE)(?:\s+(?:LOW_PRIORITY|DELAYED|HIGH_PRIORITY|IGNORE))*\s+(?:INTO\s+)?"
    + _QUALIFIED
    + rb"\s*(?:\([^()]*\)\s*)?VALUES\s*",
    re.I,
)
_COLUMN_RE = re.compile(
    rb"^\s*(`(?:[^`]|``)+`|\"(?:[^\"]|\"\")+\")\s+"
    rb"([A-Za-z][\w ]*?(?:\s*\((?:[^()']|'(?:[^'\\]|\\.|'')*')*\))?"
    rb"(?:\s+(?:unsigned|signed|zerofill))*)"
    rb"(?=\s|,|$)(.*)$",
    re.I,
)
_USE_RE = re.compile(rb"^USE\s+(" + _IDENT + rb")\s*;", re.I)
_CREATE_DB_RE = re.compile(
    rb"^CREATE\s+(?:DATABASE|SCHEMA)\s+(?:/\*!\d+\s+IF\s+NOT\s+EXISTS\s*\*/\s*|IF\s+NOT\s+EXISTS\s+)?("
    + _IDENT
    + rb")",
    re.I,
)
_LOCK_RE = re.compile(rb"^LOCK\s+TABLES\b", re.I)
_UNLOCK_RE = re.compile(rb"^UNLOCK\s+TABLES\b", re.I)
_DISABLE_KEYS_RE = re.compile(rb"ALTER\s+TABLE\s+" + _QUALIFIED + rb"\s+DISABLE\s+KEYS", re.I)
_ENABLE_KEYS_RE = re.compile(rb"ALTER\s+TABLE\s+" + _QUALIFIED + rb"\s+ENABLE\s+KEYS", re.I)
_DELIMITER_RE = re.compile(rb"^DELIMITER\s+(\S+)", re.I)
_VIEW_RE = re.compile(rb"^/\*!50001\s+VIEW\s+" + _QUALIFIED, re.I)
_ERROR_RE = re.compile(
    rb"^(?:(?:mysqldump|mariadb-dump|mysqlpump|mydumper|mysql|mariadb)(?:\.exe)?:\s|"
    rb"ERROR\s+\d+\s|Warning:\s|Got error\b)",
    re.I,
)
_STRING_RE = re.compile(rb"'(?:[^'\\]|\\.|'')*'|\"(?:[^\"\\]|\\.|\"\")*\"", re.S)
_NESTED_PAREN_RE = re.compile(rb"\([^()]*\(")
_SPECIAL_OUT_RE = re.compile(rb"[()'\";]")
_SPECIAL_SQ_RE = re.compile(rb"[\\']")
_SPECIAL_DQ_RE = re.compile(rb"[\\\"]")

_BACKSLASH = ord("\\")
_SQUOTE = ord("'")
_DQUOTE = ord('"')
_LPAREN = ord("(")
_RPAREN = ord(")")


def unquote_ident(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace").strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in '`"':
        q = text[0]
        return text[1:-1].replace(q + q, q)
    return text


@dataclass
class TableScan:
    name: str
    columns: list[ColumnInfo] = field(default_factory=list)
    created: bool = False
    insert_statements: int = 0
    rows: int = 0


class _InsertScanner:
    """Counts top-level value tuples of one INSERT statement across lines."""

    __slots__ = ("depth", "malformed", "quote", "rows")

    def __init__(self) -> None:
        self.depth = 0
        self.quote: int | None = None
        self.rows = 0
        self.malformed = False

    def feed(self, data: bytes, pos: int) -> bool:
        """Consume ``data[pos:]``; return True once the terminating ``;`` is seen."""
        if self.quote is None and self.depth == 0:
            fast = self._fast(data, pos)
            if fast is not None:
                return fast
        return self._slow(data, pos)

    def _fast(self, data: bytes, pos: int) -> bool | None:
        # Common case: the line holds complete tuples. Remove string literals in
        # C, then count parentheses, if nothing ambiguous remains.
        body = _STRING_RE.sub(b"", data[pos:] if pos else data)
        if b"'" in body or b'"' in body:
            return None
        opens = body.count(b"(")
        if opens != body.count(b")") or _NESTED_PAREN_RE.search(body):
            return None
        semi = body.rfind(b";")
        if semi >= 0 and body[semi + 1 :].strip():
            return None  # text after the terminator: let the slow path decide
        self.rows += opens
        return semi >= 0

    def _slow(self, data: bytes, pos: int) -> bool:
        i, n = pos, len(data)
        while i < n:
            if self.quote is not None:
                pattern = _SPECIAL_SQ_RE if self.quote == _SQUOTE else _SPECIAL_DQ_RE
                m = pattern.search(data, i)
                if m is None:
                    return False
                j = m.start()
                if data[j] == _BACKSLASH:
                    i = j + 2
                    continue
                if j + 1 < n and data[j + 1] == self.quote:
                    i = j + 2
                    continue
                self.quote = None
                i = j + 1
                continue
            m = _SPECIAL_OUT_RE.search(data, i)
            if m is None:
                return False
            j = m.start()
            c = data[j]
            if c in (_SQUOTE, _DQUOTE):
                self.quote = c
            elif c == _LPAREN:
                if self.depth == 0:
                    self.rows += 1
                self.depth += 1
            elif c == _RPAREN:
                self.depth -= 1
                if self.depth < 0:
                    self.malformed = True
                    self.depth = 0
            elif self.depth == 0:  # ';' outside any tuple ends the statement
                return True
            i = j + 1
        return False

    @property
    def open_state(self) -> str:
        if self.quote is not None:
            return "inside a string literal"
        if self.depth:
            return "inside a value tuple"
        return "before the terminating ';'"


@dataclass
class DumpScan:
    """Everything the static scanner learned about a dump."""

    bytes_read: int = 0
    lines: int = 0
    significant_lines: int = 0
    header: str | None = None
    dump_tool: str | None = None
    server_version: str | None = None
    footer: str | None = None
    statements_after_footer: int = 0
    tables: dict[str, TableScan] = field(default_factory=dict)
    databases: list[str] = field(default_factory=list)
    views: list[str] = field(default_factory=list)
    lock_tables: int = 0
    unlock_tables: int = 0
    disable_keys: int = 0
    enable_keys: int = 0
    final_delimiter: str = ";"
    error_lines: list[tuple[int, str]] = field(default_factory=list)
    binary_garbage: bool = False
    unterminated: str | None = None
    malformed_inserts: int = 0
    rows_counted: bool = True

    @property
    def created_tables(self) -> dict[str, TableScan]:
        return {n: t for n, t in self.tables.items() if t.created}

    @property
    def insert_only_tables(self) -> list[str]:
        return sorted(n for n, t in self.tables.items() if not t.created and t.insert_statements)

    @property
    def total_rows(self) -> int:
        return sum(t.rows for t in self.tables.values())


class DumpScanner:
    """Feed lines with :meth:`feed`, then call :meth:`finish`."""

    def __init__(self, count_rows: bool = True) -> None:
        self.scan = DumpScan(rows_counted=count_rows)
        self._count_rows = count_rows
        self._delimiter = b";"
        self._create: TableScan | None = None
        self._create_line = 0
        self._create_columns_open = False
        self._insert: _InsertScanner | None = None
        self._insert_table: TableScan | None = None
        self._insert_line = 0
        self._last_terminated = True
        self._last_line_no = 0

    def _table(self, raw_name: bytes) -> TableScan:
        name = unquote_ident(raw_name)
        table = self.scan.tables.get(name)
        if table is None:
            table = self.scan.tables[name] = TableScan(name=name)
        return table

    def feed(self, raw: bytes) -> None:
        s = self.scan
        s.lines += 1
        s.bytes_read += len(raw)
        lineno = s.lines

        if self._insert is not None:
            if self._insert.feed(raw, 0):
                self._end_insert()
            return

        if lineno <= 5 and b"\x00" in raw:
            s.binary_garbage = True
        stripped = raw.strip()
        if not stripped:
            return
        if lineno <= 5 and s.header is None:
            m = _HEADER_RE.match(stripped)
            if m:
                s.header = stripped.decode("utf-8", "replace")
                s.dump_tool = "mysqldump" if m.group(1) == b"MySQL" else "mariadb-dump"
                if m.group(3):
                    s.server_version = m.group(3).decode("utf-8", "replace")
        if stripped.startswith(b"--"):
            fm = _FOOTER_RE.match(stripped)
            if fm:
                s.footer = stripped.decode("utf-8", "replace")
                s.statements_after_footer = 0
            return
        if _ERROR_RE.match(stripped) and self._create is None:
            if len(s.error_lines) < 10:
                s.error_lines.append((lineno, stripped[:200].decode("utf-8", "replace")))
            return

        s.significant_lines += 1
        self._last_line_no = lineno
        if s.footer is not None:
            s.statements_after_footer += 1

        if self._create is not None:
            if self._create_columns_open:
                cm = _COLUMN_RE.match(stripped)
                if cm:
                    rest = cm.group(3).upper()
                    self._create.columns.append(
                        ColumnInfo(
                            name=unquote_ident(cm.group(1)),
                            type=cm.group(2).decode("utf-8", "replace").strip(),
                            nullable=b"NOT NULL" not in rest,
                            primary_key=b"PRIMARY KEY" in rest,
                        )
                    )
                elif stripped.startswith(b")"):
                    self._create_columns_open = False
            if stripped.endswith(self._delimiter):
                self._create = None
                self._last_terminated = True
            else:
                self._last_terminated = False
            return

        dm = _DELIMITER_RE.match(stripped)
        if dm:
            self._delimiter = dm.group(1)
            self._last_terminated = True
            return

        terminated = stripped.endswith(self._delimiter)

        cm = _CREATE_TABLE_RE.match(stripped)
        if cm:
            table = self._table(cm.group(1))
            table.created = True
            table.columns = []
            if not terminated:
                self._create = table
                self._create_line = lineno
                self._create_columns_open = True
            self._last_terminated = terminated
            return

        im = _INSERT_RE.match(stripped)
        if im:
            table = self._table(im.group(1))
            if self._count_rows:
                scanner = _InsertScanner()
                self._insert_table = table
                self._insert_line = lineno
                if scanner.feed(raw, raw.find(stripped) + im.end()):
                    self._insert = scanner
                    self._end_insert()
                else:
                    self._insert = scanner
                    self._last_terminated = False
            else:
                table.insert_statements += 1
                self._last_terminated = terminated
            return

        if (m := _USE_RE.match(stripped)) or (m := _CREATE_DB_RE.match(stripped)):
            db = unquote_ident(m.group(1))
            if db not in s.databases:
                s.databases.append(db)
        elif _LOCK_RE.match(stripped):
            s.lock_tables += 1
        elif _UNLOCK_RE.match(stripped):
            s.unlock_tables += 1
        elif m := _VIEW_RE.match(stripped):
            s.views.append(unquote_ident(m.group(1)))
        else:
            if _DISABLE_KEYS_RE.search(stripped):
                s.disable_keys += 1
            if _ENABLE_KEYS_RE.search(stripped):
                s.enable_keys += 1
        self._last_terminated = terminated

    def _end_insert(self) -> None:
        assert self._insert is not None
        assert self._insert_table is not None
        self._insert_table.insert_statements += 1
        self._insert_table.rows += self._insert.rows
        if self._insert.malformed:
            self.scan.malformed_inserts += 1
        self._insert = None
        self._insert_table = None
        self._last_terminated = True

    def finish(self) -> DumpScan:
        s = self.scan
        s.final_delimiter = self._delimiter.decode("utf-8", "replace")
        if self._insert is not None and self._insert_table is not None:
            s.unterminated = (
                f"INSERT INTO `{self._insert_table.name}` starting at line "
                f"{self._insert_line} ends {self._insert.open_state}"
            )
            # Rows seen before the cut are still counted for diagnostics.
            self._insert_table.rows += self._insert.rows
            self._insert_table.insert_statements += 1
        elif self._create is not None:
            s.unterminated = (
                f"CREATE TABLE `{self._create.name}` starting at line "
                f"{self._create_line} is not terminated"
            )
        elif not self._last_terminated:
            s.unterminated = (
                f"last statement (line {self._last_line_no}) does not end with "
                f"'{self._delimiter.decode('utf-8', 'replace')}'"
            )
        return s


def scan_lines(lines: Iterable[bytes], *, count_rows: bool = True) -> DumpScan:
    scanner = DumpScanner(count_rows=count_rows)
    for line in lines:
        scanner.feed(line)
    return scanner.finish()


@dataclass
class SqlOptions:
    expected_sha256: str | None = None
    max_age_hours: float | None = None
    min_size_bytes: int = 1
    expect_tables: Sequence[str] = field(default_factory=tuple)
    allow_empty: bool = False
    require_footer: bool = True
    """Fail when the ``-- Dump completed`` footer is missing (warn otherwise)."""
    count_rows: bool = True
    """Count rows in INSERT statements (exact for standard dumps; costs CPU)."""
    restore: RestoreConfig | None = None
    """Also restore into a throwaway MySQL/MariaDB database."""


def verify_sql_dump(
    path: str | Path,
    options: SqlOptions | None = None,
    *,
    now: datetime | None = None,
) -> Report:
    """Verify a ``.sql`` / ``.sql.gz`` / ``.sql.zst`` dump; optionally restore it."""
    opts = options or SqlOptions()
    src_path = Path(path)
    report = Report(kind="sql", target=str(path))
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

    compression: Compression = source.compression  # type: ignore[assignment]
    scanner = DumpScanner(count_rows=opts.count_rows)
    decompress_error: str | None = None
    try:
        for line in iter_lines(iter_chunks(src_path, compression)):
            scanner.feed(line)
    except DecompressionError as exc:
        decompress_error = str(exc)
    scan = scanner.finish()

    if compression != "none":
        if decompress_error:
            report.fail("decompress", decompress_error, bytes_recovered=scan.bytes_read)
        else:
            report.ok_(
                "decompress",
                f"{compression} stream complete ({human_bytes(scan.bytes_read)} of SQL)",
            )
    elif decompress_error:  # pragma: no cover - plain reads only fail with OSError
        report.fail("read", decompress_error)

    _static_checks(report, scan, opts)
    tables = _tables_from_scan(scan)
    row_source = "static" if opts.count_rows else "none"
    extra: dict[str, object] = {
        "dump_tool": scan.dump_tool,
        "server_version": scan.server_version,
        "views": scan.views,
        "databases": scan.databases,
    }

    if opts.restore is not None:
        from bakprobe.mysql_restore import restore_and_inspect

        if not report.ok:
            report.skip("restore", "skipped because static checks failed")
        else:
            restored = restore_and_inspect(src_path, compression, scan, opts.restore, report)
            if restored is not None:
                if opts.count_rows:
                    _cross_check(report, scan, restored.tables)
                tables = restored.tables
                row_source = "restore"
                extra["restore_server_version"] = restored.server_version
                extra["restore_target"] = restored.target_description

    report.manifest = Manifest(
        kind="sql",
        engine="mysql",
        source=source,
        tables=tables,
        row_count_source=row_source,
        payload_size_bytes=scan.bytes_read,
        extra=extra,
    )
    report.finish()
    report.manifest.checks = report.check_statuses()
    report.manifest.verified_ok = report.ok
    return report


def _tables_from_scan(scan: DumpScan) -> dict[str, TableInfo]:
    return {
        name: TableInfo(
            name=name,
            row_count=t.rows if scan.rows_counted else None,
            columns=list(t.columns),
        )
        for name, t in sorted(scan.tables.items())
    }


def _static_checks(report: Report, scan: DumpScan, opts: SqlOptions) -> None:
    if scan.binary_garbage:
        report.fail(
            "sql_text",
            "file starts with binary data, not SQL text (double-compressed or wrong file?)",
        )
        return
    if scan.significant_lines == 0:
        report.fail("not_empty", "dump contains no SQL statements")
        return
    report.ok_(
        "not_empty",
        f"{scan.significant_lines:,} statement lines, {human_bytes(scan.bytes_read)}",
    )

    if scan.header:
        report.ok_("header", scan.header.removeprefix("-- "))
    else:
        report.warn("header", "no mysqldump/mariadb-dump header found in the first lines")

    if scan.error_lines:
        line, text = scan.error_lines[0]
        report.fail(
            "error_output",
            f"dump contains tool error/warning output at line {line}: {text}",
            lines=[{"line": n, "text": t} for n, t in scan.error_lines],
        )
    else:
        report.ok_("error_output", "no dump-tool error output in file")

    if scan.unterminated:
        report.fail("statements", f"truncated dump: {scan.unterminated}")
    elif scan.malformed_inserts:
        report.fail(
            "statements",
            f"{scan.malformed_inserts} INSERT statement(s) have unbalanced parentheses",
        )
    else:
        report.ok_("statements", "all statements terminated")

    problems = []
    if scan.lock_tables != scan.unlock_tables:
        problems.append(f"LOCK TABLES x{scan.lock_tables} vs UNLOCK TABLES x{scan.unlock_tables}")
    if scan.disable_keys != scan.enable_keys:
        problems.append(f"DISABLE KEYS x{scan.disable_keys} vs ENABLE KEYS x{scan.enable_keys}")
    if scan.final_delimiter != ";":
        problems.append(f"DELIMITER left as {scan.final_delimiter!r} at end of file")
    if problems:
        report.fail("markers", "unbalanced DDL/DML markers: " + "; ".join(problems))
    else:
        report.ok_(
            "markers",
            f"balanced (LOCK/UNLOCK x{scan.lock_tables}, DISABLE/ENABLE KEYS x{scan.disable_keys})",
        )

    if scan.footer and not scan.statements_after_footer:
        report.ok_("footer", scan.footer.removeprefix("-- "))
    else:
        msg = (
            f"{scan.statements_after_footer} statement line(s) after the dump footer"
            if scan.footer
            else "missing '-- Dump completed' footer (dump did not finish?)"
        )
        if opts.require_footer:
            report.fail("footer", msg)
        else:
            report.warn("footer", msg)

    created = scan.created_tables
    rows = f", {scan.total_rows:,} rows" if scan.rows_counted else ""
    if not created and not scan.tables:
        if opts.allow_empty:
            report.warn("tables", "dump contains no tables")
        else:
            report.fail("tables", "dump contains no CREATE TABLE or INSERT statements")
    else:
        report.ok_(
            "tables",
            f"{len(created)} tables{rows}",
            row_counts={n: t.rows for n, t in scan.tables.items()} if scan.rows_counted else {},
        )
    if scan.insert_only_tables:
        report.warn(
            "insert_without_create",
            f"INSERTs for table(s) without CREATE TABLE: {', '.join(scan.insert_only_tables)}",
        )
    check_expected_tables(report, scan.tables, opts.expect_tables)


def _cross_check(report: Report, scan: DumpScan, restored: dict[str, TableInfo]) -> None:
    mismatches = {}
    for name, t in scan.tables.items():
        got = restored.get(name)
        if got is None:
            mismatches[name] = {"dump_rows": t.rows, "restored_rows": None}
        elif got.row_count is not None and got.row_count != t.rows:
            mismatches[name] = {"dump_rows": t.rows, "restored_rows": got.row_count}
    if mismatches:
        first = next(iter(mismatches))
        report.fail(
            "restore_row_match",
            f"restored data differs from the dump for {len(mismatches)} table(s), e.g. "
            f"{first}: dump {mismatches[first]['dump_rows']} rows, restored "
            f"{mismatches[first]['restored_rows']}",
            mismatches=mismatches,
        )
    else:
        report.ok_("restore_row_match", "restored row counts match the dump's INSERTs")
