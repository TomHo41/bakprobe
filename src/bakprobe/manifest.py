"""Backup manifests: a deterministic JSON description of a verified backup.

A manifest records what a backup contained (tables, columns, row counts, schema
hash, file checksum) and how verification went, so two backups taken at
different times can be compared with ``bakprobe diff``. Every manifest carries a
``manifest_sha256`` over its own canonical JSON so a damaged or hand-edited
manifest is detected.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from bakprobe import __version__
from bakprobe.errors import ManifestError
from bakprobe.redact import redact_obj

MANIFEST_FORMAT = 1

_INT_DISPLAY_WIDTH_RE = re.compile(r"^(tinyint|smallint|mediumint|int|integer|bigint)\(\d+\)")
_SPACE_RE = re.compile(r"\s+")


def normalize_type(column_type: str) -> str:
    """Normalize a column type for comparison across engines and server versions.

    Lowercases, collapses whitespace and drops integer display widths
    (``int(11)`` and ``int`` are the same type; MySQL 8 stopped printing widths).
    """
    t = _SPACE_RE.sub(" ", column_type.strip().lower())
    return _INT_DISPLAY_WIDTH_RE.sub(r"\1", t)


@dataclass
class ColumnInfo:
    name: str
    type: str
    nullable: bool | None = None
    primary_key: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "type": self.type,
            "nullable": self.nullable,
            "primary_key": self.primary_key,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ColumnInfo:
        return cls(
            name=str(data["name"]),
            type=str(data.get("type", "")),
            nullable=data.get("nullable"),
            primary_key=bool(data.get("primary_key", False)),
        )


@dataclass
class TableInfo:
    name: str
    row_count: int | None = None
    columns: list[ColumnInfo] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "row_count": self.row_count,
            "columns": [c.to_dict() for c in self.columns],
        }

    @classmethod
    def from_dict(cls, name: str, data: dict[str, Any]) -> TableInfo:
        rc = data.get("row_count")
        return cls(
            name=name,
            row_count=int(rc) if rc is not None else None,
            columns=[ColumnInfo.from_dict(c) for c in data.get("columns", [])],
        )


@dataclass
class SourceInfo:
    path: str
    size_bytes: int
    sha256: str
    mtime: str
    compression: str = "none"

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "mtime": self.mtime,
            "compression": self.compression,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SourceInfo:
        return cls(
            path=str(data.get("path", "")),
            size_bytes=int(data.get("size_bytes", 0)),
            sha256=str(data.get("sha256", "")),
            mtime=str(data.get("mtime", "")),
            compression=str(data.get("compression", "none")),
        )


def compute_schema_hash(tables: dict[str, TableInfo]) -> str:
    """SHA-256 over table names and their ordered (column, normalized type) pairs."""
    canonical = {
        name: [[c.name, normalize_type(c.type)] for c in tables[name].columns]
        for name in sorted(tables)
    }
    blob = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


@dataclass
class Manifest:
    kind: str
    """Which command produced it: ``sqlite`` or ``sql``."""
    engine: str
    """``sqlite`` or ``mysql``."""
    source: SourceInfo
    tables: dict[str, TableInfo]
    row_count_source: str
    """``sqlite`` (exact), ``restore`` (exact, from a MySQL restore), ``static``
    (parsed from INSERT statements) or ``none``."""
    checks: dict[str, str] = field(default_factory=dict)
    verified_ok: bool = True
    payload_size_bytes: int | None = None
    created_at: str = field(default_factory=utc_now_iso)
    tool_version: str = __version__
    extra: dict[str, Any] = field(default_factory=dict)
    schema_hash: str = ""

    def __post_init__(self) -> None:
        if not self.schema_hash:
            self.schema_hash = compute_schema_hash(self.tables)

    @property
    def total_rows(self) -> int | None:
        counts = [t.row_count for t in self.tables.values()]
        if any(c is None for c in counts):
            return None
        return sum(c for c in counts if c is not None)

    def to_dict(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            "format": MANIFEST_FORMAT,
            "tool_version": self.tool_version,
            "created_at": self.created_at,
            "kind": self.kind,
            "engine": self.engine,
            "source": self.source.to_dict(),
            "payload_size_bytes": self.payload_size_bytes,
            "schema_hash": self.schema_hash,
            "row_count_source": self.row_count_source,
            "verified_ok": self.verified_ok,
            "checks": dict(sorted(self.checks.items())),
            "tables": {name: self.tables[name].to_dict() for name in sorted(self.tables)},
            "extra": self.extra,
        }
        body = dict(redact_obj(body))
        body["manifest_sha256"] = _self_hash(body)
        return body

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Manifest:
        fmt = data.get("format")
        if fmt != MANIFEST_FORMAT:
            raise ManifestError(f"unsupported manifest format {fmt!r} (expected {MANIFEST_FORMAT})")
        try:
            tables_raw = data["tables"]
            if not isinstance(tables_raw, dict):
                raise ManifestError("manifest 'tables' must be an object")
            return cls(
                kind=str(data["kind"]),
                engine=str(data["engine"]),
                source=SourceInfo.from_dict(data["source"]),
                tables={n: TableInfo.from_dict(n, t) for n, t in tables_raw.items()},
                row_count_source=str(data.get("row_count_source", "none")),
                checks={str(k): str(v) for k, v in data.get("checks", {}).items()},
                verified_ok=bool(data.get("verified_ok", True)),
                payload_size_bytes=data.get("payload_size_bytes"),
                created_at=str(data.get("created_at", "")),
                tool_version=str(data.get("tool_version", "")),
                extra=dict(data.get("extra", {})),
                schema_hash=str(data.get("schema_hash", "")),
            )
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise ManifestError(f"malformed manifest: {exc!r}") from exc

    def save(self, path: str | os.PathLike[str]) -> Path:
        """Write the manifest atomically (temp file + rename in the target directory)."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self.to_dict(), indent=2, sort_keys=False) + "\n"
        fd, tmp = tempfile.mkstemp(prefix=".bakprobe-", suffix=".json", dir=target.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            os.replace(tmp, target)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
        return target


def _self_hash(body: dict[str, Any]) -> str:
    stripped = {k: v for k, v in body.items() if k != "manifest_sha256"}
    blob = json.dumps(stripped, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()


@dataclass
class LoadedManifest:
    manifest: Manifest
    path: Path
    integrity_ok: bool
    """False when the stored ``manifest_sha256`` does not match the content."""
    integrity_message: str


def load_manifest(path: str | os.PathLike[str]) -> LoadedManifest:
    """Load a manifest, verifying its self-checksum.

    Raises :class:`ManifestError` if the file is missing or not a manifest at all.
    A checksum mismatch is *not* an exception; it is reported via ``integrity_ok``
    so callers can treat it as a verification failure.
    """
    p = Path(path)
    try:
        raw = p.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise ManifestError(f"manifest not found: {p}") from exc
    except OSError as exc:
        raise ManifestError(f"cannot read manifest {p}: {exc.strerror}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ManifestError(f"manifest {p} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ManifestError(f"manifest {p} must contain a JSON object")
    manifest = Manifest.from_dict(data)
    stored = data.get("manifest_sha256")
    if not stored:
        return LoadedManifest(manifest, p, False, "manifest has no manifest_sha256")
    actual = _self_hash(data)
    if actual != stored:
        return LoadedManifest(
            manifest, p, False, "manifest_sha256 mismatch: file was modified or corrupted"
        )
    return LoadedManifest(manifest, p, True, "manifest checksum ok")
