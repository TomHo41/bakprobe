"""Batch verification of a backup directory driven by a TOML config."""

from __future__ import annotations

import logging
import os
import socket
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path
from typing import Any

from bakprobe import __version__
from bakprobe.config import BackupSpec, NotifyPolicy, VerifyDirConfig
from bakprobe.diff import DiffOptions, diff_manifests
from bakprobe.errors import ConfigError, ManifestError
from bakprobe.manifest import load_manifest
from bakprobe.mysql_restore import RestoreConfig
from bakprobe.notify import WebhookError, send_webhook
from bakprobe.redact import display_webhook, redact_obj
from bakprobe.report import Report, Status
from bakprobe.sql_static import SqlOptions, verify_sql_dump
from bakprobe.sqlite_check import SqliteOptions, verify_sqlite

log = logging.getLogger(__name__)


@dataclass
class BackupResult:
    spec: BackupSpec
    file: Path | None
    report: Report
    diff: Report | None = None
    baseline: str | None = None
    """``updated``, ``created``, ``kept`` or ``None`` when baselines are off."""

    @property
    def ok(self) -> bool:
        return self.report.ok and (self.diff is None or self.diff.ok)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.spec.name,
            "type": self.spec.type,
            "file": str(self.file) if self.file else None,
            "ok": self.ok,
            "report": self.report.to_dict(),
            "diff": self.diff.to_dict() if self.diff else None,
            "baseline": self.baseline,
        }


@dataclass
class BatchReport:
    directory: Path
    results: list[BackupResult] = field(default_factory=list)
    notification: dict[str, Any] | None = None

    @property
    def ok(self) -> bool:
        return all(r.ok for r in self.results)

    @property
    def failed(self) -> list[BackupResult]:
        return [r for r in self.results if not r.ok]

    def summary(self) -> str:
        n = len(self.results)
        bad = len(self.failed)
        if not bad:
            return f"{n} backup file(s) verified, all passed"
        return f"{bad} of {n} backup file(s) FAILED"

    def to_dict(self) -> dict[str, Any]:
        body = {
            "bakprobe_version": __version__,
            "kind": "verify-dir",
            "directory": str(self.directory),
            "ok": self.ok,
            "status": Status.PASS.value if self.ok else Status.FAIL.value,
            "summary": self.summary(),
            "results": [r.to_dict() for r in self.results],
            "notification": self.notification,
        }
        return dict(redact_obj(body))


def _restore_config(spec: BackupSpec) -> RestoreConfig | None:
    if spec.restore == "docker":
        return RestoreConfig(docker_image=spec.docker_image)
    if spec.restore == "mysql":
        assert spec.mysql_url_env is not None
        url = os.environ.get(spec.mysql_url_env)
        if not url:
            raise ConfigError(
                f"backup '{spec.name}': environment variable {spec.mysql_url_env} is not set"
            )
        return RestoreConfig(mysql_url=url, client=spec.mysql_client)
    return None


def _verify_file(spec: BackupSpec, path: Path, *, check_age: bool, now: datetime | None) -> Report:
    max_age = spec.max_age_hours if check_age else None
    if spec.type == "sqlite":
        return verify_sqlite(
            path,
            SqliteOptions(
                max_age_hours=max_age,
                min_size_bytes=spec.min_size_bytes,
                expect_tables=tuple(spec.expect_tables),
                allow_empty=spec.allow_empty,
                quick=spec.quick,
                allow_fk_violations=spec.allow_fk_violations,
            ),
            now=now,
        )
    return verify_sql_dump(
        path,
        SqlOptions(
            max_age_hours=max_age,
            min_size_bytes=spec.min_size_bytes,
            expect_tables=tuple(spec.expect_tables),
            allow_empty=spec.allow_empty,
            require_footer=spec.require_footer,
            count_rows=spec.count_rows,
            restore=_restore_config(spec),
        ),
        now=now,
    )


def _find_files(directory: Path, pattern: str) -> list[Path]:
    files = [p for p in directory.glob(pattern) if p.is_file() and not p.name.endswith(".sha256")]
    return sorted(files, key=lambda p: (p.stat().st_mtime, p.name), reverse=True)


def verify_dir(
    directory: str | os.PathLike[str],
    config: VerifyDirConfig,
    *,
    now: datetime | None = None,
    max_age_hours: float | None = None,
    manifest_dir: Path | None = None,
    update_baselines: bool | None = None,
    rebaseline: bool = False,
    webhook_url: str | None = None,
    notify: NotifyPolicy | None = None,
) -> BatchReport:
    """Verify every ``[[backup]]`` entry of ``config`` against files in ``directory``.

    For each entry the newest matching file (or all, with ``select = "all"``)
    is verified; the newest must be younger than ``max_age_hours``. When a
    manifest directory is configured, the newest file is also compared with the
    previous good manifest (the baseline), which is replaced after a clean run.
    """
    root = Path(directory)
    batch = BatchReport(directory=root)
    mdir = manifest_dir or config.manifest_dir
    update = config.update_baselines if update_baselines is None else update_baselines

    # Pre-flight: configuration problems are usage errors, not backup failures.
    for spec in config.backups:
        _restore_config(spec)

    for spec in config.backups:
        if max_age_hours is not None:
            spec = replace(spec, max_age_hours=max_age_hours)  # noqa: PLW2901
        files = _find_files(root, spec.pattern) if root.is_dir() else []
        if not files:
            report = Report(kind=spec.type, target=str(root / spec.pattern))
            reason = (
                f"no file matching {spec.pattern!r}"
                if root.is_dir()
                else f"directory {root} does not exist"
            )
            report.fail("exists", f"backup missing: {reason}")
            batch.results.append(BackupResult(spec, None, report.finish()))
            continue
        selected = files if spec.select == "all" else files[:1]
        for index, path in enumerate(selected):
            newest = index == 0
            report = _verify_file(spec, path, check_age=newest, now=now)
            result = BackupResult(spec, path, report)
            if newest and mdir is not None and report.manifest is not None:
                _compare_baseline(result, mdir, update=update, rebaseline=rebaseline)
            batch.results.append(result)

    url = webhook_url or config.webhook_url
    policy = notify or config.notify
    if url and (policy == "always" or (policy == "failure" and not batch.ok)):
        batch.notification = _notify(url, batch)
    return batch


def _compare_baseline(result: BackupResult, mdir: Path, *, update: bool, rebaseline: bool) -> None:
    spec, report = result.spec, result.report
    assert report.manifest is not None
    baseline_path = mdir / f"{spec.name}.json"
    if baseline_path.exists():
        try:
            baseline = load_manifest(baseline_path)
        except ManifestError as exc:
            diff = Report(kind="diff", target=str(baseline_path))
            diff.fail("baseline_manifest", str(exc))
            result.diff = diff.finish()
        else:
            result.diff = diff_manifests(
                baseline,
                report.manifest,
                DiffOptions(
                    max_drop_pct=spec.max_drop_pct,
                    min_baseline_rows=spec.min_baseline_rows,
                    allow_schema_changes=spec.allow_schema_changes,
                    ignore_tables=tuple(spec.ignore_tables),
                ),
            )
    existed = baseline_path.exists()
    if not update:
        result.baseline = "kept"
        return
    if report.ok and (result.diff is None or result.diff.ok or rebaseline):
        report.manifest.save(baseline_path)
        result.baseline = "updated" if existed else "created"
    else:
        result.baseline = "kept"


def _notify(url: str, batch: BatchReport) -> dict[str, Any]:
    host = socket.gethostname()
    lines = [f"bakprobe on {host}: {batch.summary()} in {batch.directory}"]
    for r in batch.results:
        if r.ok:
            continue
        checks = r.report.failures + (r.diff.failures if r.diff else [])
        first = checks[0] if checks else None
        reason = f"{first.name}: {first.message}" if first else "failed"
        lines.append(f"- {r.spec.name} ({r.file.name if r.file else 'missing'}): {reason}")
    info: dict[str, Any] = {"target": display_webhook(url), "sent": False, "error": None}
    try:
        send_webhook(
            url,
            "\n".join(lines),
            {
                "ok": batch.ok,
                "summary": batch.summary(),
                "results": [r.to_dict() for r in batch.results],
            },
        )
        info["sent"] = True
    except WebhookError as exc:
        info["error"] = str(exc)
        log.warning("%s", exc)
    return info
