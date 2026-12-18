"""Checks shared by every backup type: presence, size, checksum and freshness."""

from __future__ import annotations

from collections.abc import Collection, Sequence
from datetime import datetime, timezone
from pathlib import Path

from bakprobe.errors import UsageError
from bakprobe.fileio import detect_compression, normalize_sha256, read_sha256_sidecar, sha256_file
from bakprobe.manifest import SourceInfo
from bakprobe.report import Report, human_bytes


def check_source(
    report: Report,
    path: Path,
    *,
    expected_sha256: str | None = None,
    max_age_hours: float | None = None,
    min_size_bytes: int = 1,
    now: datetime | None = None,
) -> SourceInfo | None:
    """Run the source-file checks and return file facts.

    Returns ``None`` when the file cannot be analysed further (missing,
    unreadable, empty); the corresponding failure has already been recorded.
    Checksum and freshness failures are recorded but do not stop analysis.
    """
    if not path.exists():
        report.fail("exists", "backup file not found")
        return None
    if not path.is_file():
        report.fail("exists", "path is not a regular file")
        return None
    try:
        stat = path.stat()
        digest = sha256_file(path)
        compression = detect_compression(path)
    except OSError as exc:
        report.fail("exists", f"backup file is not readable: {exc.strerror or exc}")
        return None

    mtime = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc)
    report.ok_(
        "exists",
        f"{human_bytes(stat.st_size)}, sha256 {digest[:12]}…",
        size_bytes=stat.st_size,
        sha256=digest,
    )
    info = SourceInfo(
        path=str(path.resolve()),
        size_bytes=stat.st_size,
        sha256=digest,
        mtime=mtime.replace(microsecond=0).isoformat(),
        compression=compression,
    )

    if stat.st_size == 0:
        report.fail("size", "file is empty (0 bytes)")
        return None
    if stat.st_size < min_size_bytes:
        report.fail(
            "size",
            f"file is {stat.st_size} bytes, below the minimum of {min_size_bytes}",
            size_bytes=stat.st_size,
            min_size_bytes=min_size_bytes,
        )

    _check_checksum(report, path, digest, expected_sha256)
    if max_age_hours is not None:
        check_freshness(report, mtime, max_age_hours, now=now)
    return info


def _check_checksum(report: Report, path: Path, digest: str, expected: str | None) -> None:
    source = "--sha256"
    if expected is None:
        sidecar = read_sha256_sidecar(path)
        if sidecar is None:
            report.skip("checksum", "no expected checksum given and no .sha256 sidecar")
            return
        expected, sidecar_path = sidecar
        source = sidecar_path.name
    try:
        expected = normalize_sha256(expected)
    except UsageError as exc:
        report.fail("checksum", str(exc))
        return
    if expected == digest:
        report.ok_("checksum", f"matches {source}", expected=expected)
    else:
        report.fail(
            "checksum",
            f"SHA-256 mismatch against {source}",
            expected=expected,
            actual=digest,
        )


def check_freshness(
    report: Report, mtime: datetime, max_age_hours: float, *, now: datetime | None = None
) -> None:
    current = now or datetime.now(timezone.utc)
    age_h = (current - mtime).total_seconds() / 3600
    details = {
        "age_hours": round(age_h, 2),
        "max_age_hours": max_age_hours,
        "mtime": mtime.replace(microsecond=0).isoformat(),
    }
    if age_h > max_age_hours:
        report.fail(
            "freshness",
            f"backup is {age_h:.1f}h old, older than the allowed {max_age_hours:g}h",
            **details,
        )
    elif age_h < -0.25:
        report.warn("freshness", f"backup mtime is {-age_h:.1f}h in the future", **details)
    else:
        report.ok_("freshness", f"{age_h:.1f}h old (max {max_age_hours:g}h)", **details)


def check_expected_tables(
    report: Report, tables: Collection[str], expected: Sequence[str]
) -> None:
    if not expected:
        return
    missing = [t for t in expected if t not in tables]
    if missing:
        report.fail(
            "expected_tables",
            f"missing expected table(s): {', '.join(missing)}",
            missing=missing,
        )
    else:
        report.ok_("expected_tables", f"all {len(expected)} expected tables present")
