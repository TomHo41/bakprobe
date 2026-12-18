"""Exception types and process exit codes."""

from __future__ import annotations

EXIT_OK = 0
"""All checks passed (warnings allowed)."""
EXIT_FAILURE = 1
"""A backup failed verification or a regression was detected."""
EXIT_USAGE = 2
"""Bad command line, unreadable config/manifest, or missing tooling."""


class BakprobeError(Exception):
    """Base class for all bakprobe errors."""

    exit_code: int = EXIT_USAGE


class UsageError(BakprobeError):
    """The tool was invoked incorrectly or the environment is missing something it needs."""

    exit_code = EXIT_USAGE


class ConfigError(UsageError):
    """A configuration file is missing, unparsable, or contains invalid values."""


class ManifestError(UsageError):
    """A manifest file is missing, unparsable, or of an unsupported format."""


class DecompressionError(BakprobeError):
    """A compressed backup could not be fully decompressed (truncated or corrupt)."""

    exit_code = EXIT_FAILURE


class RestoreError(BakprobeError):
    """Restoring a dump into the temporary MySQL/MariaDB target failed."""

    exit_code = EXIT_FAILURE
