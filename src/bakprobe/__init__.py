"""bakprobe: verify database backups by actually loading them.

Library entry points::

    from bakprobe import verify_sqlite, verify_sql_dump, diff_manifests, load_manifest

    report = verify_sqlite("backups/app.db.gz")
    if not report.ok:
        for check in report.failures:
            print(check.name, check.message)
"""

from __future__ import annotations

__version__ = "0.1.0"

from bakprobe.diff import DiffOptions, diff_manifests
from bakprobe.manifest import Manifest, load_manifest
from bakprobe.report import Check, Report, Status
from bakprobe.sql_static import SqlOptions, verify_sql_dump
from bakprobe.sqlite_check import SqliteOptions, verify_sqlite

__all__ = [
    "Check",
    "DiffOptions",
    "Manifest",
    "Report",
    "SqlOptions",
    "SqliteOptions",
    "Status",
    "__version__",
    "diff_manifests",
    "load_manifest",
    "verify_sql_dump",
    "verify_sqlite",
]
