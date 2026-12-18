"""Read-only access to backup files: compression detection, streaming, hashing.

Source backups are only ever opened with ``"rb"``. Anything that has to be
written (decompressed copies, snapshots) goes into a private temporary
directory created by :func:`temp_workdir` and removed on exit.
"""

from __future__ import annotations

import contextlib
import gzip
import hashlib
import os
import re
import shutil
import tempfile
import zlib
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Literal

from bakprobe.errors import DecompressionError, UsageError

Compression = Literal["none", "gzip", "zstd"]

CHUNK_SIZE = 1 << 20

_GZIP_MAGIC = b"\x1f\x8b"
_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def detect_compression(path: Path) -> Compression:
    """Detect compression from magic bytes, falling back to the file suffix."""
    with open(path, "rb") as fh:
        head = fh.read(4)
    if head.startswith(_GZIP_MAGIC):
        return "gzip"
    if head.startswith(_ZSTD_MAGIC):
        return "zstd"
    return "none"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def normalize_sha256(value: str) -> str:
    """Validate a hex SHA-256 digest (optionally ``sha256:``-prefixed)."""
    v = value.strip()
    if v.lower().startswith("sha256:"):
        v = v[7:]
    if not _SHA256_RE.match(v):
        raise UsageError(f"not a SHA-256 hex digest: {value!r}")
    return v.lower()


def read_sha256_sidecar(path: Path) -> tuple[str, Path] | None:
    """Return the digest from ``<file>.sha256`` (``sha256sum`` format) if present."""
    sidecar = path.with_name(path.name + ".sha256")
    if not sidecar.is_file():
        return None
    try:
        text = sidecar.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in text.splitlines():
        token = line.strip().split(maxsplit=1)
        if not token:
            continue
        try:
            return normalize_sha256(token[0]), sidecar
        except UsageError:
            return None
    return None


def _zstd_module() -> object:
    try:
        import zstandard
    except ImportError as exc:  # pragma: no cover - depends on environment
        raise UsageError(
            "this backup is zstd-compressed; install the optional extra: "
            "pip install 'bakprobe[zstd]'"
        ) from exc
    return zstandard


def _iter_raw(path: Path) -> Iterator[bytes]:
    with open(path, "rb") as fh:
        while chunk := fh.read(CHUNK_SIZE):
            yield chunk


def _iter_gzip(path: Path) -> Iterator[bytes]:
    try:
        with gzip.open(path, "rb") as fh:
            # read1() hands over what has been decoded so far, so the data before
            # a truncation point still reaches the scanner for diagnostics.
            while chunk := fh.read1(CHUNK_SIZE):
                yield chunk
    except EOFError as exc:
        raise DecompressionError(
            "gzip stream is truncated (ended before the end-of-stream marker)"
        ) from exc
    except (gzip.BadGzipFile, zlib.error) as exc:
        raise DecompressionError(f"gzip stream is corrupt: {exc}") from exc


def _iter_zstd(path: Path) -> Iterator[bytes]:
    zstandard = _zstd_module()
    error_type: type[BaseException] = getattr(zstandard, "ZstdError", Exception)
    decompressor = zstandard.ZstdDecompressor()  # type: ignore[attr-defined]
    try:
        dobj = decompressor.decompressobj()
        frame_complete = False
        with open(path, "rb") as fh:
            while chunk := fh.read(CHUNK_SIZE):
                while chunk:
                    out = dobj.decompress(chunk)
                    if out:
                        yield out
                    if dobj.eof:
                        # Multi-frame file: continue with the next frame.
                        chunk = dobj.unused_data
                        frame_complete = True
                        dobj = decompressor.decompressobj()
                        if chunk:
                            frame_complete = False
                    else:
                        frame_complete = False
                        chunk = b""
        if not frame_complete:
            raise DecompressionError("zstd stream is truncated (incomplete frame)")
    except error_type as exc:
        raise DecompressionError(f"zstd stream is corrupt: {exc}") from exc


def iter_chunks(path: Path, compression: Compression | None = None) -> Iterator[bytes]:
    """Yield the decompressed payload of a backup in chunks.

    Raises :class:`DecompressionError` (lazily, while iterating) if a compressed
    stream is truncated or corrupt.
    """
    comp = compression or detect_compression(path)
    if comp == "gzip":
        return _iter_gzip(path)
    if comp == "zstd":
        return _iter_zstd(path)
    return _iter_raw(path)


def iter_lines(chunks: Iterable[bytes]) -> Iterator[bytes]:
    """Split a chunk stream into lines, keeping line endings."""
    pending = b""
    try:
        for chunk in chunks:
            data = pending + chunk if pending else chunk
            start = 0
            while True:
                nl = data.find(b"\n", start)
                if nl < 0:
                    break
                yield data[start : nl + 1]
                start = nl + 1
            pending = data[start:]
    except DecompressionError:
        # Hand over the partial line before the cut so it can be diagnosed.
        if pending:
            yield pending
        raise
    if pending:
        yield pending


def decompress_to(path: Path, dest: Path, compression: Compression | None = None) -> int:
    """Write the decompressed payload of ``path`` to ``dest``; return bytes written."""
    written = 0
    with open(dest, "wb") as out:
        for chunk in iter_chunks(path, compression):
            out.write(chunk)
            written += len(chunk)
    return written


@contextlib.contextmanager
def temp_workdir(prefix: str = "bakprobe-") -> Iterator[Path]:
    """A private (0700) temporary directory that is always removed afterwards."""
    path = Path(tempfile.mkdtemp(prefix=prefix))
    try:
        os.chmod(path, 0o700)
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)
