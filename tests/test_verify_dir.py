from __future__ import annotations

import gzip
import json
import sqlite3
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from bakprobe.config import load_config, parse_config
from bakprobe.errors import ConfigError
from bakprobe.verify_dir import verify_dir
from conftest import FIXTURES, age_file, gzip_file, make_sqlite

CONFIG = """
manifest_dir = "manifests"

[defaults]
max_age_hours = 26
max_drop_pct = 20

[[backup]]
name = "app"
pattern = "app-*.db.gz"
expect_tables = ["users", "orders"]

[[backup]]
name = "shop"
pattern = "shop-*.sql.gz"
"""


@pytest.fixture
def backup_dir(tmp_path: Path) -> Path:
    d = tmp_path / "backups"
    d.mkdir()
    db = make_sqlite(tmp_path / "app.db")
    gzip_file(db, d / "app-2026-12-17.db.gz")
    (d / "shop-2026-12-17.sql.gz").write_bytes(
        gzip.compress((FIXTURES / "shop_mysqldump.sql").read_bytes())
    )
    return d


@pytest.fixture
def config_file(tmp_path: Path) -> Path:
    p = tmp_path / "bakprobe.toml"
    p.write_text(CONFIG)
    return p


def test_all_backups_pass_and_baselines_created(backup_dir: Path, config_file: Path) -> None:
    batch = verify_dir(backup_dir, load_config(config_file))
    assert batch.ok, [c.to_dict() for r in batch.results for c in r.report.failures]
    assert [r.spec.name for r in batch.results] == ["app", "shop"]
    assert [r.baseline for r in batch.results] == ["created", "created"]
    assert (config_file.parent / "manifests" / "app.json").exists()


def test_stale_backup_detected(backup_dir: Path, config_file: Path) -> None:
    age_file(backup_dir / "app-2026-12-17.db.gz", 50)
    batch = verify_dir(backup_dir, load_config(config_file))
    assert not batch.ok
    app = batch.results[0]
    check = app.report.get("freshness")
    assert check is not None
    assert check.status.value == "fail"
    assert check.details["age_hours"] >= 49
    assert batch.results[1].ok


def test_cli_max_age_override(backup_dir: Path, config_file: Path) -> None:
    age_file(backup_dir / "shop-2026-12-17.sql.gz", 5)
    batch = verify_dir(backup_dir, load_config(config_file), max_age_hours=1)
    assert not batch.results[1].ok


def test_newest_file_is_selected(backup_dir: Path, config_file: Path) -> None:
    old = backup_dir / "shop-2026-12-10.sql.gz"
    old.write_bytes(b"garbage")
    age_file(old, 24 * 7)
    batch = verify_dir(backup_dir, load_config(config_file))
    assert batch.ok
    assert batch.results[1].file is not None
    assert batch.results[1].file.name == "shop-2026-12-17.sql.gz"


def test_select_all_verifies_every_file(backup_dir: Path, tmp_path: Path) -> None:
    old = backup_dir / "shop-2026-12-10.sql.gz"
    old.write_bytes(b"garbage")
    age_file(old, 24 * 7)
    cfg = parse_config(
        {
            "backup": [
                {"name": "shop", "pattern": "shop-*.sql.gz", "select": "all", "max_age_hours": 26}
            ]
        }
    )
    batch = verify_dir(backup_dir, cfg)
    assert len(batch.results) == 2
    assert batch.results[0].ok  # newest
    assert not batch.results[1].ok  # older garbage file
    # Freshness only applies to the newest file.
    assert batch.results[1].report.get("freshness") is None


def test_missing_backup(backup_dir: Path, config_file: Path) -> None:
    (backup_dir / "app-2026-12-17.db.gz").unlink()
    batch = verify_dir(backup_dir, load_config(config_file))
    app = batch.results[0]
    assert not app.ok
    assert app.file is None
    assert "backup missing" in app.report.failures[0].message


def test_missing_directory(tmp_path: Path, config_file: Path) -> None:
    batch = verify_dir(tmp_path / "not-mounted", load_config(config_file))
    assert not batch.ok
    assert all("does not exist" in r.report.failures[0].message for r in batch.results)


def test_regression_against_baseline(backup_dir: Path, config_file: Path, tmp_path: Path) -> None:
    config = load_config(config_file)
    assert verify_dir(backup_dir, config).ok  # creates baselines

    # Next night's backup lost most of its orders and the settings table.
    db = make_sqlite(tmp_path / "app2.db")
    conn = sqlite3.connect(db)
    conn.execute("DELETE FROM orders WHERE id > 10")
    conn.execute("DROP TABLE settings")
    conn.commit()
    conn.close()
    target = backup_dir / "app-2026-12-18.db.gz"
    gzip_file(db, target)

    batch = verify_dir(backup_dir, config)
    app = batch.results[0]
    assert app.report.ok  # the file itself is a healthy database...
    assert app.diff is not None
    assert not app.diff.ok  # ...but it regressed against the baseline
    failed = {c.name for c in app.diff.failures}
    assert failed == {"tables", "row_counts"}
    assert app.baseline == "kept"  # bad backups never become the new baseline

    # An operator accepts the change explicitly.
    batch = verify_dir(backup_dir, config, rebaseline=True)
    assert batch.results[0].baseline == "updated"
    assert verify_dir(backup_dir, config).ok


class _Hook(BaseHTTPRequestHandler):
    received: list[dict[str, Any]] = []  # noqa: RUF012

    def do_POST(self) -> None:
        length = int(self.headers["Content-Length"])
        _Hook.received.append(json.loads(self.rfile.read(length)))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def webhook() -> Iterator[str]:
    _Hook.received = []
    server = HTTPServer(("127.0.0.1", 0), _Hook)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}/services/T000/B000/SecretHookToken"
    server.shutdown()
    server.server_close()


def test_webhook_called_on_failure(backup_dir: Path, config_file: Path, webhook: str) -> None:
    age_file(backup_dir / "app-2026-12-17.db.gz", 72)
    batch = verify_dir(backup_dir, load_config(config_file), webhook_url=webhook)

    assert batch.notification is not None
    assert batch.notification["sent"] is True
    assert "SecretHookToken" not in batch.notification["target"]
    assert len(_Hook.received) == 1
    body = _Hook.received[0]
    assert "1 of 2 backup file(s) FAILED" in body["text"]
    assert "app" in body["text"]
    assert "freshness" in body["text"]
    assert body["bakprobe"]["ok"] is False
    assert "SecretHookToken" not in json.dumps(batch.to_dict())


def test_webhook_not_called_on_success(backup_dir: Path, config_file: Path, webhook: str) -> None:
    batch = verify_dir(backup_dir, load_config(config_file), webhook_url=webhook)
    assert batch.notification is None
    assert _Hook.received == []
    verify_dir(backup_dir, load_config(config_file), webhook_url=webhook, notify="always")
    assert len(_Hook.received) == 1


def test_webhook_failure_is_reported_not_raised(backup_dir: Path, config_file: Path) -> None:
    age_file(backup_dir / "app-2026-12-17.db.gz", 72)
    batch = verify_dir(
        backup_dir, load_config(config_file), webhook_url="http://127.0.0.1:9/hook/Secret123"
    )
    assert batch.notification is not None
    assert batch.notification["sent"] is False
    assert "Secret123" not in str(batch.notification["error"])


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({}, "at least one"),
        ({"backup": [{"pattern": "x.db"}]}, "missing required key 'name'"),
        ({"backup": [{"name": "a", "pattern": "x.bin"}]}, "cannot infer type"),
        ({"backup": [{"name": "a", "pattern": "x.db", "max_age_hourz": 1}]}, "unknown key"),
        ({"backup": [{"name": "a", "pattern": "x.db", "max_age_hours": "1"}]}, "must be int"),
        ({"backup": [{"name": "a", "pattern": "x.db", "allow_empty": 1}]}, "must be bool"),
        ({"backup": [{"name": "a", "pattern": "/etc/x.db"}]}, "relative"),
        ({"backup": [{"name": "a b", "pattern": "x.db"}]}, "name may only"),
        ({"backup": [{"name": "a", "pattern": "x.db", "restore": "docker"}]}, "only supported"),
        ({"backup": [{"name": "a", "pattern": "x.sql", "restore": "docker"}]}, "docker_image"),
        ({"backup": [{"name": "a", "pattern": "x.sql", "restore": "mysql"}]}, "mysql_url_env"),
        (
            {"backup": [{"name": "a", "pattern": "x.db"}, {"name": "a", "pattern": "y.db"}]},
            "duplicate",
        ),
        ({"notify": "sometimes", "backup": [{"name": "a", "pattern": "x.db"}]}, "notify"),
        ({"surprise": 1, "backup": [{"name": "a", "pattern": "x.db"}]}, "top-level"),
    ],
)
def test_config_validation(data: dict[str, Any], message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        parse_config(data)


def test_config_file_errors(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "missing.toml")
    bad = tmp_path / "bad.toml"
    bad.write_text("[[backup]\nname=")
    with pytest.raises(ConfigError, match="invalid TOML"):
        load_config(bad)


def test_missing_mysql_url_env_is_config_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SHOP_DB_URL", raising=False)
    cfg = parse_config(
        {
            "backup": [
                {
                    "name": "s",
                    "pattern": "*.sql",
                    "restore": "mysql",
                    "mysql_url_env": "SHOP_DB_URL",
                }
            ]
        }
    )
    with pytest.raises(ConfigError, match="SHOP_DB_URL"):
        verify_dir(tmp_path, cfg)


def test_webhook_url_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MY_HOOK", "https://hooks.example.com/x")
    cfg = parse_config({"webhook_url_env": "MY_HOOK", "backup": [{"name": "a", "pattern": "x.db"}]})
    assert cfg.webhook_url == "https://hooks.example.com/x"
    assert "hooks.example.com" not in repr(cfg)


def test_example_config_is_valid() -> None:
    config = load_config(Path(__file__).parent.parent / "examples" / "bakprobe.toml")
    assert [b.name for b in config.backups] == ["app", "analytics", "shop", "legacy"]
    assert config.backups[2].restore == "docker"
