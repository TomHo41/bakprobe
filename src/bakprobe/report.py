"""Check results and reports, with JSON and human-readable rendering."""

from __future__ import annotations

import enum
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from bakprobe import __version__
from bakprobe.redact import redact, redact_obj

if TYPE_CHECKING:
    from bakprobe.manifest import Manifest


class Status(str, enum.Enum):
    PASS = "pass"
    WARN = "warn"
    FAIL = "fail"
    SKIP = "skip"

    def __str__(self) -> str:
        return self.value


@dataclass
class Check:
    name: str
    status: Status
    message: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "status": self.status.value,
            "message": self.message,
        }
        if self.details:
            out["details"] = self.details
        return out


@dataclass
class Report:
    """The outcome of verifying one backup (or comparing two manifests)."""

    kind: str
    target: str
    checks: list[Check] = field(default_factory=list)
    manifest: Manifest | None = None
    extra: dict[str, Any] = field(default_factory=dict)
    duration_s: float | None = None
    _started: float = field(default_factory=time.monotonic, repr=False)

    def add(
        self, name: str, status: Status, message: str = "", **details: Any
    ) -> Check:
        check = Check(name=name, status=status, message=message, details=details)
        self.checks.append(check)
        return check

    def ok_(self, name: str, message: str = "", **details: Any) -> Check:
        return self.add(name, Status.PASS, message, **details)

    def warn(self, name: str, message: str = "", **details: Any) -> Check:
        return self.add(name, Status.WARN, message, **details)

    def fail(self, name: str, message: str = "", **details: Any) -> Check:
        return self.add(name, Status.FAIL, message, **details)

    def skip(self, name: str, message: str = "", **details: Any) -> Check:
        return self.add(name, Status.SKIP, message, **details)

    def get(self, name: str) -> Check | None:
        for check in self.checks:
            if check.name == name:
                return check
        return None

    @property
    def ok(self) -> bool:
        return not any(c.status is Status.FAIL for c in self.checks)

    @property
    def failures(self) -> list[Check]:
        return [c for c in self.checks if c.status is Status.FAIL]

    @property
    def warnings(self) -> list[Check]:
        return [c for c in self.checks if c.status is Status.WARN]

    @property
    def status(self) -> Status:
        if not self.ok:
            return Status.FAIL
        if self.warnings:
            return Status.WARN
        return Status.PASS

    def finish(self) -> Report:
        if self.duration_s is None:
            self.duration_s = round(time.monotonic() - self._started, 3)
        return self

    def check_statuses(self) -> dict[str, str]:
        """Worst status per check name (a name may appear more than once)."""
        order = {Status.SKIP: 0, Status.PASS: 1, Status.WARN: 2, Status.FAIL: 3}
        out: dict[str, Status] = {}
        for c in self.checks:
            if c.name not in out or order[c.status] > order[out[c.name]]:
                out[c.name] = c.status
        return {k: v.value for k, v in out.items()}

    def to_dict(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            "bakprobe_version": __version__,
            "kind": self.kind,
            "target": self.target,
            "ok": self.ok,
            "status": self.status.value,
            "duration_s": self.duration_s,
            "checks": [c.to_dict() for c in self.checks],
        }
        if self.extra:
            body["extra"] = self.extra
        if self.manifest is not None:
            body["manifest"] = self.manifest.to_dict()
        return dict(redact_obj(body))


_LABELS = {Status.PASS: "PASS", Status.WARN: "WARN", Status.FAIL: "FAIL", Status.SKIP: "SKIP"}


def human_bytes(n: int | None) -> str:
    if n is None:
        return "?"
    size = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024 or unit == "TiB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} B"  # pragma: no cover


def render_checks(report: Report, indent: str = "  ") -> list[str]:
    width = max((len(c.name) for c in report.checks), default=0)
    return [
        redact(f"{indent}{_LABELS[c.status]:<4}  {c.name:<{width}}  {c.message}".rstrip())
        for c in report.checks
    ]


def summary_line(report: Report) -> str:
    bits = [f"{_LABELS[report.status]}", report.kind, report.target]
    m = report.manifest
    if m is not None:
        rows = m.total_rows
        bits.append(
            f"{len(m.tables)} tables"
            + (f", {rows:,} rows" if rows is not None else "")
        )
    if report.duration_s is not None:
        bits.append(f"{report.duration_s:.2f}s")
    return redact("  ".join(bits))


def render_text(report: Report) -> str:
    lines = [redact(f"bakprobe {report.kind} {report.target}")]
    lines.extend(render_checks(report))
    lines.append(f"RESULT: {summary_line(report)}")
    return "\n".join(lines)
