# Contributing to bakprobe

Thanks for helping make backups more trustworthy. Bug reports, dump samples that confuse the
scanner, and pull requests are all welcome.

## Development setup

```bash
git clone https://github.com/your-org/bakprobe
cd bakprobe
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

## Checks

CI runs the same commands on Python 3.10–3.13 on Linux, macOS and Windows:

```bash
ruff check .
ruff format --check .
mypy
pytest
```

The MySQL integration test is skipped unless a server is available:

```bash
docker run -d --rm --name bakprobe-it -e MYSQL_ROOT_PASSWORD=root -p 3306:3306 mysql:8.4
BAKPROBE_TEST_MYSQL_URL='mysql://root:root@127.0.0.1:3306/' pytest -m mysql
```

## Ground rules

- **Never write to a source backup.** Open sources with `"rb"` only. Put anything derived
  (decompressed copies, snapshots, option files) in `fileio.temp_workdir()`.
- **Never leak credentials.** Register every secret you parse with `redact.register_secret`.
  Pass passwords to subprocesses through files or the environment, never argv. Add a test to
  `tests/test_redact.py` for any new output path.
- **Keep checks deterministic.** A check should give the same answer for the same bytes. If a
  result depends on timing or the environment, it's a warning at most.
- **Exit codes are API.** `0` means pass, `1` means verification failure or regression, `2`
  means usage or configuration error.
- **Keep dependencies minimal.** The core uses only the standard library (plus `tomli` on 3.10).
  Optional features go behind extras.
- Every bug fix needs a test that fails without it. For scanner bugs, a minimal dump snippet
  in `tests/test_sql_static.py` is ideal.

## Commit and PR style

- Keep pull requests focused, and describe the user-visible change.
- Add an entry under `## [Unreleased]` in `CHANGELOG.md`.

## Releasing (maintainers)

1. Bump `__version__` in `src/bakprobe/__init__.py` and move the changelog entries under a new
   version heading.
2. Commit, then tag: `git tag v0.2.0 && git push --tags`.
3. The `release` workflow builds the sdist and wheel, checks them, and publishes to PyPI with
   trusted publishing. It then creates a GitHub release.
