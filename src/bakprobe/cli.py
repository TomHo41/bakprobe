"""Command-line interface.

Exit codes: 0 = all checks passed, 1 = verification failure or regression,
2 = usage/config error (bad arguments, unreadable config or manifest, missing tooling).
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
from collections.abc import Sequence
from pathlib import Path
from types import FrameType
from typing import Any

from bakprobe import __version__
from bakprobe.config import load_config
from bakprobe.diff import DiffOptions, diff_manifests
from bakprobe.errors import EXIT_FAILURE, EXIT_OK, EXIT_USAGE, BakprobeError
from bakprobe.fileio import normalize_sha256
from bakprobe.manifest import load_manifest
from bakprobe.mysql_restore import RestoreConfig
from bakprobe.notify import validate_webhook_url
from bakprobe.redact import RedactingFilter, redact
from bakprobe.report import Report, render_checks, render_text, summary_line
from bakprobe.sql_static import SqlOptions, verify_sql_dump
from bakprobe.sqlite_check import SqliteOptions, verify_sqlite
from bakprobe.verify_dir import BatchReport, verify_dir

log = logging.getLogger("bakprobe")

MYSQL_URL_ENV = "BAKPROBE_MYSQL_URL"
WEBHOOK_ENV = "BAKPROBE_WEBHOOK_URL"


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:  # argparse already exits with 2
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, f"{self.prog}: error: {redact(message)}\n")


def _non_negative(value: str) -> float:
    try:
        f = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {value!r}") from None
    if f < 0:
        raise argparse.ArgumentTypeError("must be >= 0")
    return f


def _sha256(value: str) -> str:
    try:
        return normalize_sha256(value)
    except BakprobeError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _add_output(p: argparse.ArgumentParser) -> None:
    p.add_argument("--json", action="store_true", help="print a JSON report to stdout")
    p.add_argument("-q", "--quiet", action="store_true", help="print only the result line")


def _add_backup_common(p: argparse.ArgumentParser) -> None:
    _add_output(p)
    p.add_argument(
        "--save-manifest",
        metavar="FILE",
        type=Path,
        help="write a JSON manifest for later 'bakprobe diff'",
    )
    p.add_argument(
        "--sha256",
        type=_sha256,
        metavar="HEX",
        help="expected SHA-256 of the file (default: read <file>.sha256 if present)",
    )
    p.add_argument(
        "--max-age-hours",
        type=_non_negative,
        metavar="H",
        help="fail if the file is older than H hours",
    )
    p.add_argument(
        "--min-size",
        type=int,
        default=1,
        metavar="BYTES",
        help="fail if the file is smaller than BYTES (default: 1)",
    )
    p.add_argument(
        "--expect-table",
        action="append",
        default=[],
        metavar="NAME",
        help="fail if this table is missing (repeatable)",
    )
    p.add_argument(
        "--allow-empty", action="store_true", help="do not fail when the backup contains no tables"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="bakprobe",
        description="Verify SQLite and MySQL/MariaDB backups by actually loading them.",
        epilog="Exit codes: 0 pass, 1 verification failure/regression, 2 usage or config error.",
    )
    parser.add_argument("--version", action="version", version=f"bakprobe {__version__}")
    parser.add_argument(
        "-v", "--verbose", action="count", default=0, help="log progress to stderr (-vv for debug)"
    )
    sub = parser.add_subparsers(
        dest="command", required=True, metavar="COMMAND", parser_class=_Parser
    )

    p = sub.add_parser(
        "sqlite",
        help="verify a SQLite database file (.db, .db.gz, .db.zst)",
        description="Snapshot a SQLite backup into a temp dir and run "
        "integrity_check, foreign_key_check, row counts and schema extraction.",
    )
    p.add_argument("path", type=Path)
    _add_backup_common(p)
    p.add_argument(
        "--quick",
        action="store_true",
        help="use PRAGMA quick_check instead of the full integrity_check",
    )
    p.add_argument(
        "--allow-fk-violations",
        action="store_true",
        help="report foreign key violations as warnings",
    )
    p.add_argument(
        "--snapshot",
        choices=("auto", "backup-api", "copy"),
        default="auto",
        help="how to copy an uncompressed source (default: auto = backup API, "
        "falling back to a byte copy)",
    )

    p = sub.add_parser(
        "sql",
        help="verify a mysqldump/mariadb-dump file (.sql, .sql.gz, .sql.zst)",
        description="Statically check a SQL dump and optionally restore it "
        "into a throwaway MySQL/MariaDB database.",
    )
    p.add_argument("path", type=Path)
    _add_backup_common(p)
    p.add_argument(
        "--allow-missing-footer",
        action="store_true",
        help="warn instead of fail when the '-- Dump completed' footer is missing",
    )
    p.add_argument(
        "--no-row-count",
        action="store_true",
        help="skip counting rows in INSERT statements (faster on huge dumps)",
    )
    restore = p.add_argument_group("restore (optional)")
    restore.add_argument(
        "--restore", action="store_true", help=f"restore using the URL in ${MYSQL_URL_ENV}"
    )
    restore.add_argument(
        "--mysql-url",
        metavar="URL",
        help="restore into a temp database on this server, e.g. "
        "mysql://user:pass@host:3306 (prefer $"
        + MYSQL_URL_ENV
        + " to keep the password out of the process list)",
    )
    restore.add_argument(
        "--docker",
        metavar="IMAGE",
        help="restore into a throwaway container, e.g. mysql:8 or mariadb:11",
    )
    restore.add_argument(
        "--mysql-client", metavar="BIN", help="mysql/mariadb client binary (default: found on PATH)"
    )
    restore.add_argument(
        "--docker-timeout",
        type=_non_negative,
        default=180.0,
        metavar="S",
        help="seconds to wait for the container to start (default: 180)",
    )

    p = sub.add_parser(
        "diff",
        help="compare two manifests and fail on regressions",
        description="Compare a current manifest against a baseline.",
    )
    p.add_argument("baseline", type=Path)
    p.add_argument("current", type=Path)
    _add_output(p)
    p.add_argument(
        "--max-drop-pct",
        type=_non_negative,
        default=20.0,
        metavar="PCT",
        help="fail if any table loses more than PCT%% of its rows (default: 20)",
    )
    p.add_argument(
        "--min-baseline-rows",
        type=int,
        default=0,
        metavar="N",
        help="ignore row drops on tables with fewer than N baseline rows",
    )
    p.add_argument(
        "--allow-schema-changes",
        action="store_true",
        help="warn instead of fail on removed or retyped columns",
    )
    p.add_argument(
        "--ignore-table",
        action="append",
        default=[],
        metavar="PATTERN",
        help="leave tables matching this glob out of the comparison (repeatable)",
    )

    p = sub.add_parser(
        "verify-dir",
        help="verify a directory of backups using a TOML config",
        description="Batch-verify backups, check freshness, compare against "
        "rolling baselines and optionally notify a webhook.",
    )
    p.add_argument("directory", type=Path)
    p.add_argument("--config", "-c", type=Path, required=True, metavar="FILE")
    _add_output(p)
    p.add_argument(
        "--max-age-hours",
        type=_non_negative,
        metavar="H",
        help="override max_age_hours for every backup",
    )
    p.add_argument(
        "--manifest-dir",
        type=Path,
        metavar="DIR",
        help="directory of baseline manifests (overrides the config)",
    )
    p.add_argument(
        "--no-update-baselines",
        action="store_true",
        help="compare against baselines but never replace them",
    )
    p.add_argument(
        "--rebaseline",
        action="store_true",
        help="accept regressions: replace baselines after verification passes",
    )
    p.add_argument(
        "--webhook", metavar="URL", help=f"webhook to notify (default: config or ${WEBHOOK_ENV})"
    )
    p.add_argument(
        "--notify",
        choices=("failure", "always", "never"),
        help="when to call the webhook (default: config, else failure)",
    )
    return parser


def _setup_logging(verbosity: int) -> None:
    level = logging.WARNING - 10 * min(verbosity, 2)
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("bakprobe: %(levelname)s: %(message)s"))
    handler.addFilter(RedactingFilter())
    root = logging.getLogger("bakprobe")
    root.handlers[:] = [handler]
    root.setLevel(level)
    root.propagate = False


def _emit_report(report: Report, args: argparse.Namespace) -> None:
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    elif args.quiet:
        print(summary_line(report))
    else:
        print(render_text(report))


def _save_manifest(report: Report, path: Path | None) -> None:
    if path is None:
        return
    if report.manifest is None:
        log.warning("no manifest written: the backup could not be analysed")
        return
    report.manifest.save(path)
    log.info("manifest written to %s", path)


def _cmd_sqlite(args: argparse.Namespace) -> int:
    report = verify_sqlite(
        args.path,
        SqliteOptions(
            expected_sha256=args.sha256,
            max_age_hours=args.max_age_hours,
            min_size_bytes=args.min_size,
            expect_tables=tuple(args.expect_table),
            allow_empty=args.allow_empty,
            quick=args.quick,
            allow_fk_violations=args.allow_fk_violations,
            snapshot=args.snapshot,
        ),
    )
    _save_manifest(report, args.save_manifest)
    _emit_report(report, args)
    return EXIT_OK if report.ok else EXIT_FAILURE


def _cmd_sql(args: argparse.Namespace) -> int:
    restore: RestoreConfig | None = None
    url = args.mysql_url
    if args.restore and not url and not args.docker:
        url = os.environ.get(MYSQL_URL_ENV)
        if not url:
            raise BakprobeError(f"--restore needs ${MYSQL_URL_ENV}, --mysql-url or --docker")
    if url or args.docker:
        restore = RestoreConfig(
            mysql_url=url,
            docker_image=args.docker,
            client=args.mysql_client,
            docker_timeout=args.docker_timeout,
        )
    report = verify_sql_dump(
        args.path,
        SqlOptions(
            expected_sha256=args.sha256,
            max_age_hours=args.max_age_hours,
            min_size_bytes=args.min_size,
            expect_tables=tuple(args.expect_table),
            allow_empty=args.allow_empty,
            require_footer=not args.allow_missing_footer,
            count_rows=not args.no_row_count,
            restore=restore,
        ),
    )
    _save_manifest(report, args.save_manifest)
    _emit_report(report, args)
    return EXIT_OK if report.ok else EXIT_FAILURE


def _cmd_diff(args: argparse.Namespace) -> int:
    baseline = load_manifest(args.baseline)
    current = load_manifest(args.current)
    report = diff_manifests(
        baseline,
        current,
        DiffOptions(
            max_drop_pct=args.max_drop_pct,
            min_baseline_rows=args.min_baseline_rows,
            allow_schema_changes=args.allow_schema_changes,
            ignore_tables=tuple(args.ignore_table),
        ),
    )
    _emit_report(report, args)
    return EXIT_OK if report.ok else EXIT_FAILURE


def render_batch(batch: BatchReport, quiet: bool = False) -> str:
    lines: list[str] = []
    if not quiet:
        lines.append(redact(f"bakprobe verify-dir {batch.directory}"))
        for r in batch.results:
            lines.append("")
            lines.append(redact(f"[{r.spec.name}] {r.file or r.report.target}"))
            lines.extend(render_checks(r.report))
            if r.diff is not None:
                lines.append("  -- compared with baseline --")
                lines.extend(render_checks(r.diff))
            if r.baseline:
                lines.append(f"  baseline: {r.baseline}")
        if batch.notification:
            n = batch.notification
            state = "sent" if n["sent"] else f"FAILED ({n['error']})"
            lines.append("")
            lines.append(redact(f"notification to {n['target']}: {state}"))
        lines.append("")
    lines.append(f"RESULT: {'PASS' if batch.ok else 'FAIL'}  {batch.summary()}")
    return "\n".join(lines)


def _cmd_verify_dir(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    webhook = args.webhook or os.environ.get(WEBHOOK_ENV) or None
    if webhook:
        validate_webhook_url(webhook)
    elif config.webhook_url:
        validate_webhook_url(config.webhook_url)
    batch = verify_dir(
        args.directory,
        config,
        max_age_hours=args.max_age_hours,
        manifest_dir=args.manifest_dir,
        update_baselines=False if args.no_update_baselines else None,
        rebaseline=args.rebaseline,
        webhook_url=webhook,
        notify=args.notify,
    )
    if args.json:
        print(json.dumps(batch.to_dict(), indent=2))
    else:
        print(render_batch(batch, quiet=args.quiet))
    return EXIT_OK if batch.ok else EXIT_FAILURE


_COMMANDS = {
    "sqlite": _cmd_sqlite,
    "sql": _cmd_sql,
    "diff": _cmd_diff,
    "verify-dir": _cmd_verify_dir,
}


def _on_sigterm(signum: int, frame: FrameType | None) -> None:
    # Turn SIGTERM (e.g. a cron timeout) into an exception so context managers
    # remove temp files, temp databases and containers.
    raise SystemExit(128 + signum)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _setup_logging(args.verbose)
    for stream in (sys.stdout, sys.stderr):
        # Never crash on a table name the console encoding cannot represent.
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="replace")
    previous = signal.signal(signal.SIGTERM, _on_sigterm)
    try:
        return _COMMANDS[args.command](args)
    except BakprobeError as exc:
        print(f"bakprobe: error: {redact(str(exc))}", file=sys.stderr)
        return exc.exit_code
    except KeyboardInterrupt:
        print("bakprobe: interrupted", file=sys.stderr)
        return 130
    finally:
        signal.signal(signal.SIGTERM, previous)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
