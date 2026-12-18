"""TOML configuration for ``bakprobe verify-dir``.

Example::

    manifest_dir = ".bakprobe"            # rolling baselines, relative to this file
    webhook_url_env = "BAKPROBE_WEBHOOK_URL"
    notify = "failure"                    # failure | always | never

    [defaults]
    max_age_hours = 26
    max_drop_pct = 20

    [[backup]]
    name = "app"
    pattern = "app-*.sqlite.gz"
    expect_tables = ["users", "orders"]

    [[backup]]
    name = "shop"
    pattern = "shop-*.sql.gz"
    restore = "docker"
    docker_image = "mysql:8"
"""

from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from typing import Any, Literal

from bakprobe.errors import ConfigError

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - exercised on Python 3.10 only
    import tomli as tomllib

BackupType = Literal["sqlite", "sql"]
NotifyPolicy = Literal["failure", "always", "never"]

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")
_SQL_SUFFIXES = (".sql", ".sql.gz", ".sql.zst", ".sql.zstd", ".dump", ".dump.gz")
_SQLITE_SUFFIXES = (
    ".db",
    ".sqlite",
    ".sqlite3",
    ".db3",
    ".db.gz",
    ".sqlite.gz",
    ".sqlite3.gz",
    ".db.zst",
    ".sqlite.zst",
    ".sqlite3.zst",
)

# key -> (accepted types, allowed in [defaults])
_BACKUP_KEYS: dict[str, tuple[tuple[type, ...], bool]] = {
    "name": ((str,), False),
    "pattern": ((str,), False),
    "type": ((str,), False),
    "select": ((str,), True),
    "max_age_hours": ((int, float), True),
    "min_size_bytes": ((int,), True),
    "expect_tables": ((list,), True),
    "allow_empty": ((bool,), True),
    "quick": ((bool,), True),
    "allow_fk_violations": ((bool,), True),
    "require_footer": ((bool,), True),
    "count_rows": ((bool,), True),
    "restore": ((str,), True),
    "docker_image": ((str,), True),
    "mysql_url_env": ((str,), True),
    "mysql_client": ((str,), True),
    "max_drop_pct": ((int, float), True),
    "min_baseline_rows": ((int,), True),
    "allow_schema_changes": ((bool,), True),
    "ignore_tables": ((list,), True),
}
_TOP_KEYS = {
    "webhook_url",
    "webhook_url_env",
    "notify",
    "manifest_dir",
    "update_baselines",
    "defaults",
    "backup",
}


@dataclass
class BackupSpec:
    name: str
    pattern: str
    type: BackupType
    select: Literal["newest", "all"] = "newest"
    max_age_hours: float | None = None
    min_size_bytes: int = 1
    expect_tables: list[str] = field(default_factory=list)
    allow_empty: bool = False
    quick: bool = False
    allow_fk_violations: bool = False
    require_footer: bool = True
    count_rows: bool = True
    restore: Literal["none", "docker", "mysql"] = "none"
    docker_image: str | None = None
    mysql_url_env: str | None = None
    mysql_client: str | None = None
    max_drop_pct: float = 20.0
    min_baseline_rows: int = 0
    allow_schema_changes: bool = False
    ignore_tables: list[str] = field(default_factory=list)


@dataclass
class VerifyDirConfig:
    backups: list[BackupSpec]
    webhook_url: str | None = field(default=None, repr=False)
    notify: NotifyPolicy = "failure"
    manifest_dir: Path | None = None
    update_baselines: bool = True
    source: Path | None = None

    def __repr__(self) -> str:
        return (
            f"VerifyDirConfig(backups={[b.name for b in self.backups]!r}, "
            f"webhook={'set' if self.webhook_url else 'unset'}, notify={self.notify!r}, "
            f"manifest_dir={str(self.manifest_dir) if self.manifest_dir else None!r})"
        )


def infer_type(pattern: str) -> BackupType | None:
    p = pattern.lower()
    if p.endswith(_SQL_SUFFIXES):
        return "sql"
    if p.endswith(_SQLITE_SUFFIXES):
        return "sqlite"
    return None


def _check_value(where: str, key: str, value: Any, types: tuple[type, ...]) -> None:
    # bool is an int subclass: reject True for numeric fields and 1 for bool fields.
    ok = isinstance(value, types) and not (isinstance(value, bool) and bool not in types)
    if not ok:
        names = " or ".join(t.__name__ for t in types)
        raise ConfigError(f"{where}: '{key}' must be {names}, got {type(value).__name__}")
    if isinstance(value, list) and not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{where}: '{key}' must be a list of strings")
    if isinstance(value, int | float) and not isinstance(value, bool) and value < 0:
        raise ConfigError(f"{where}: '{key}' must not be negative")


def _validate_table(where: str, table: dict[str, Any], *, defaults: bool) -> None:
    for key, value in table.items():
        spec = _BACKUP_KEYS.get(key)
        if spec is None or (defaults and not spec[1]):
            raise ConfigError(f"{where}: unknown key '{key}'")
        _check_value(where, key, value, spec[0])


def parse_config(data: dict[str, Any], base_dir: Path | None = None) -> VerifyDirConfig:
    unknown = set(data) - _TOP_KEYS
    if unknown:
        raise ConfigError(f"unknown top-level key(s): {', '.join(sorted(unknown))}")

    defaults = data.get("defaults", {})
    if not isinstance(defaults, dict):
        raise ConfigError("[defaults] must be a table")
    _validate_table("[defaults]", defaults, defaults=True)

    raw_backups = data.get("backup")
    if not isinstance(raw_backups, list) or not raw_backups:
        raise ConfigError("config must define at least one [[backup]] entry")

    backups: list[BackupSpec] = []
    seen: set[str] = set()
    for i, raw in enumerate(raw_backups, 1):
        where = f"[[backup]] #{i}"
        if not isinstance(raw, dict):
            raise ConfigError(f"{where} must be a table")
        _validate_table(where, raw, defaults=False)
        merged = {**defaults, **raw}
        for required in ("name", "pattern"):
            if required not in merged:
                raise ConfigError(f"{where}: missing required key '{required}'")
        name = merged["name"]
        where = f"[[backup]] '{name}'"
        if not _NAME_RE.match(name):
            raise ConfigError(f"{where}: name may only contain letters, digits, '.', '_', '-'")
        if name in seen:
            raise ConfigError(f"{where}: duplicate backup name")
        seen.add(name)
        pattern = merged["pattern"]
        if (
            pattern.startswith(("/", "\\"))
            or PureWindowsPath(pattern).drive
            or ".." in PureWindowsPath(pattern).parts
        ):
            raise ConfigError(f"{where}: pattern must be relative to the verified directory")
        btype = merged.get("type") or infer_type(pattern)
        if btype not in ("sqlite", "sql"):
            raise ConfigError(
                f"{where}: cannot infer type from pattern {pattern!r}; set type = 'sqlite' or 'sql'"
            )
        merged["type"] = btype
        if merged.get("select", "newest") not in ("newest", "all"):
            raise ConfigError(f"{where}: select must be 'newest' or 'all'")
        restore = merged.get("restore", "none")
        if restore not in ("none", "docker", "mysql"):
            raise ConfigError(f"{where}: restore must be 'none', 'docker' or 'mysql'")
        if restore != "none" and btype != "sql":
            raise ConfigError(f"{where}: restore is only supported for type = 'sql'")
        if restore == "docker" and not merged.get("docker_image"):
            raise ConfigError(f"{where}: restore = 'docker' needs docker_image (e.g. 'mysql:8')")
        if restore == "mysql" and not merged.get("mysql_url_env"):
            raise ConfigError(
                f"{where}: restore = 'mysql' needs mysql_url_env (the name of an environment "
                "variable holding the URL; credentials are never read from the config file)"
            )
        backups.append(BackupSpec(**merged))

    notify = data.get("notify", "failure")
    if notify not in ("failure", "always", "never"):
        raise ConfigError("notify must be 'failure', 'always' or 'never'")

    webhook = data.get("webhook_url")
    env_name = data.get("webhook_url_env")
    if webhook is not None and not isinstance(webhook, str):
        raise ConfigError("webhook_url must be a string")
    if env_name is not None:
        if not isinstance(env_name, str):
            raise ConfigError("webhook_url_env must be a string")
        webhook = os.environ.get(env_name) or webhook

    manifest_dir = data.get("manifest_dir")
    mdir: Path | None = None
    if manifest_dir is not None:
        if not isinstance(manifest_dir, str):
            raise ConfigError("manifest_dir must be a string")
        mdir = Path(manifest_dir).expanduser()
        if not mdir.is_absolute() and base_dir is not None:
            mdir = base_dir / mdir

    update = data.get("update_baselines", True)
    if not isinstance(update, bool):
        raise ConfigError("update_baselines must be true or false")

    return VerifyDirConfig(
        backups=backups,
        webhook_url=webhook or None,
        notify=notify,
        manifest_dir=mdir,
        update_baselines=update,
    )


def load_config(path: str | os.PathLike[str]) -> VerifyDirConfig:
    p = Path(path)
    try:
        with open(p, "rb") as fh:
            data = tomllib.load(fh)
    except FileNotFoundError as exc:
        raise ConfigError(f"config file not found: {p}") from exc
    except OSError as exc:
        raise ConfigError(f"cannot read config file {p}: {exc.strerror}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML in {p}: {exc}") from exc
    config = parse_config(data, base_dir=p.resolve().parent)
    config.source = p
    return config
