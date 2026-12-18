"""Compare two manifests and flag regressions between backups."""

from __future__ import annotations

import fnmatch
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from bakprobe.manifest import LoadedManifest, Manifest, TableInfo, normalize_type
from bakprobe.report import Report, Status


@dataclass
class DiffOptions:
    max_drop_pct: float = 20.0
    """Fail when a table loses more than this percentage of its rows."""
    min_baseline_rows: int = 0
    """Ignore row drops on tables that had fewer rows than this in the baseline."""
    allow_schema_changes: bool = False
    """Downgrade removed/retyped columns from failures to warnings."""
    ignore_tables: Sequence[str] = field(default_factory=tuple)
    """``fnmatch`` patterns of tables to leave out of the comparison."""


def _ignored(name: str, patterns: Sequence[str]) -> bool:
    return any(fnmatch.fnmatchcase(name, p) for p in patterns)


def diff_manifests(
    baseline: Manifest | LoadedManifest,
    current: Manifest | LoadedManifest,
    options: DiffOptions | None = None,
) -> Report:
    """Compare ``current`` against ``baseline``.

    Failures: a manifest's own checksum is broken; the current backup failed its
    verification; a table disappeared; a column disappeared or changed type
    (unless ``allow_schema_changes``); a table's row count dropped by more than
    ``max_drop_pct`` percent.
    """
    opts = options or DiffOptions()
    if opts.max_drop_pct < 0:
        raise ValueError("max_drop_pct must be >= 0")

    base_m, cur_m = _unwrap(baseline), _unwrap(current)
    target = f"{_label(baseline, base_m)} -> {_label(current, cur_m)}"
    report = Report(kind="diff", target=target)

    for role, loaded in (("baseline", baseline), ("current", current)):
        if isinstance(loaded, LoadedManifest):
            if loaded.integrity_ok:
                report.ok_(f"{role}_manifest", loaded.integrity_message)
            else:
                report.fail(f"{role}_manifest", loaded.integrity_message)

    if base_m.engine != cur_m.engine:
        report.warn("engine", f"comparing different engines: {base_m.engine} vs {cur_m.engine}")

    if cur_m.verified_ok:
        report.ok_("current_verification", "current backup passed verification")
    else:
        failed = sorted(k for k, v in cur_m.checks.items() if v == Status.FAIL.value)
        report.fail(
            "current_verification",
            "current backup failed verification: " + (", ".join(failed) or "unknown"),
            failed_checks=failed,
        )
    if base_m.source.sha256 and base_m.source.sha256 == cur_m.source.sha256:
        report.warn(
            "same_file",
            "baseline and current have the same SHA-256: the backup was not refreshed",
        )

    base_tables = {n: t for n, t in base_m.tables.items() if not _ignored(n, opts.ignore_tables)}
    cur_tables = {n: t for n, t in cur_m.tables.items() if not _ignored(n, opts.ignore_tables)}

    missing = sorted(set(base_tables) - set(cur_tables))
    added = sorted(set(cur_tables) - set(base_tables))
    if missing:
        report.fail(
            "tables",
            f"{len(missing)} table(s) disappeared: {', '.join(missing)}",
            missing=missing,
            added=added,
        )
    else:
        msg = f"all {len(base_tables)} baseline tables present"
        if added:
            msg += f"; {len(added)} new: {', '.join(added)}"
        report.ok_("tables", msg, added=added)

    _compare_columns(report, base_tables, cur_tables, opts)
    _compare_rows(report, base_tables, cur_tables, opts)

    report.extra = {
        "baseline": {
            "created_at": base_m.created_at,
            "sha256": base_m.source.sha256,
            "schema_hash": base_m.schema_hash,
            "total_rows": base_m.total_rows,
        },
        "current": {
            "created_at": cur_m.created_at,
            "sha256": cur_m.source.sha256,
            "schema_hash": cur_m.schema_hash,
            "total_rows": cur_m.total_rows,
        },
        "schema_changed": base_m.schema_hash != cur_m.schema_hash,
    }
    return report.finish()


def _unwrap(m: Manifest | LoadedManifest) -> Manifest:
    return m.manifest if isinstance(m, LoadedManifest) else m


def _label(m: Manifest | LoadedManifest, manifest: Manifest) -> str:
    if isinstance(m, LoadedManifest):
        return str(m.path)
    return manifest.source.path or manifest.created_at


def _compare_columns(
    report: Report,
    base: dict[str, TableInfo],
    cur: dict[str, TableInfo],
    opts: DiffOptions,
) -> None:
    removed: dict[str, list[str]] = {}
    retyped: dict[str, list[str]] = {}
    added: dict[str, list[str]] = {}
    nullability: dict[str, list[str]] = {}
    for name in sorted(set(base) & set(cur)):
        bcols = {c.name: c for c in base[name].columns}
        ccols = {c.name: c for c in cur[name].columns}
        if not bcols or not ccols:
            continue  # column info not available on one side
        if gone := sorted(set(bcols) - set(ccols)):
            removed[name] = gone
        if new := sorted(set(ccols) - set(bcols)):
            added[name] = new
        for col in sorted(set(bcols) & set(ccols)):
            bt, ct = normalize_type(bcols[col].type), normalize_type(ccols[col].type)
            if bt != ct:
                retyped.setdefault(name, []).append(f"{col}: {bt} -> {ct}")
            bn, cn = bcols[col].nullable, ccols[col].nullable
            if bn is not None and cn is not None and bn != cn:
                nullability.setdefault(name, []).append(
                    f"{col}: {'NULL' if bn else 'NOT NULL'} -> {'NULL' if cn else 'NOT NULL'}"
                )

    details: dict[str, Any] = {
        "removed": removed,
        "retyped": retyped,
        "added": added,
        "nullability": nullability,
    }

    def cols(by_table: dict[str, list[str]]) -> str:
        return "; ".join(f"{t}.{{{', '.join(c)}}}" for t, c in by_table.items())

    def each(by_table: dict[str, list[str]]) -> str:
        return "; ".join(f"{t}.{c}" for t, cs in by_table.items() for c in cs)

    breaking = []
    if removed:
        breaking.append("removed " + cols(removed))
    if retyped:
        breaking.append("retyped " + each(retyped))
    soft = []
    if added:
        soft.append("added " + cols(added))
    if nullability:
        soft.append("nullability " + each(nullability))

    if breaking:
        msg = "column changes: " + " | ".join(breaking + soft)
        if opts.allow_schema_changes:
            report.warn("columns", msg, **details)
        else:
            report.fail("columns", msg, **details)
    elif soft:
        report.warn("columns", "column changes: " + " | ".join(soft), **details)
    else:
        report.ok_("columns", "no column changes")


def _compare_rows(
    report: Report,
    base: dict[str, TableInfo],
    cur: dict[str, TableInfo],
    opts: DiffOptions,
) -> None:
    drops: dict[str, dict[str, Any]] = {}
    unknown: list[str] = []
    for name in sorted(set(base) & set(cur)):
        b, c = base[name].row_count, cur[name].row_count
        if b is None or c is None:
            unknown.append(name)
            continue
        if b <= 0 or c >= b or b < opts.min_baseline_rows:
            continue
        pct = (b - c) / b * 100
        if pct > opts.max_drop_pct:
            drops[name] = {"baseline": b, "current": c, "drop_pct": round(pct, 2)}

    if drops:
        worst = max(drops, key=lambda n: drops[n]["drop_pct"])
        d = drops[worst]
        report.fail(
            "row_counts",
            f"{len(drops)} table(s) lost more than {opts.max_drop_pct:g}% of rows; worst: "
            f"{worst} {d['baseline']:,} -> {d['current']:,} (-{d['drop_pct']:g}%)",
            drops=drops,
        )
    else:
        report.ok_("row_counts", f"no table dropped more than {opts.max_drop_pct:g}% of rows")
    if unknown:
        report.warn(
            "row_counts_unknown",
            f"row counts unavailable for comparison: {', '.join(unknown)}",
        )
