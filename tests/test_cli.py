from __future__ import annotations

import gzip
import json
import subprocess
import sys
from pathlib import Path

import pytest

from bakprobe.cli import main
from conftest import age_file


def test_sqlite_pass_text_output(healthy_db: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["sqlite", str(healthy_db)]) == 0
    out = capsys.readouterr().out
    assert "PASS  integrity_check" in out
    assert out.strip().splitlines()[-1].startswith("RESULT: PASS")


def test_sqlite_json_output(healthy_db: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["sqlite", str(healthy_db), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["ok"] is True
    assert data["status"] == "pass"
    assert data["manifest"]["tables"]["users"]["row_count"] == 50


def test_sqlite_failure_exit_code(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad = tmp_path / "bad.db"
    bad.write_bytes(b"not a database" * 10)
    assert main(["sqlite", str(bad)]) == 1
    assert "FAIL" in capsys.readouterr().out


def test_missing_backup_is_a_failure_not_usage(tmp_path: Path) -> None:
    assert main(["sql", str(tmp_path / "nightly.sql.gz"), "-q"]) == 1


def test_quiet_output(shop_dump: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["sql", str(shop_dump), "-q"]) == 0
    out = capsys.readouterr().out.strip().splitlines()
    assert len(out) == 1
    assert out[0].startswith("PASS  sql")


def test_truncated_gz_dump_exit_code(shop_dump: Path, tmp_path: Path) -> None:
    gz = tmp_path / "shop.sql.gz"
    data = gzip.compress(shop_dump.read_bytes())
    gz.write_bytes(data[:-40])
    assert main(["sql", str(gz)]) == 1


def test_stale_backup_exit_code(shop_dump: Path) -> None:
    age_file(shop_dump, 48)
    assert main(["sql", str(shop_dump), "--max-age-hours", "24"]) == 1
    assert main(["sql", str(shop_dump), "--max-age-hours", "72"]) == 0


def test_save_manifest_then_diff(
    tmp_path: Path, shop_dump: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    base = tmp_path / "base.json"
    cur = tmp_path / "cur.json"
    assert main(["sql", str(shop_dump), "--save-manifest", str(base)]) == 0

    # Tomorrow's dump lost the customers data.
    lines = [
        ln
        for ln in shop_dump.read_bytes().splitlines(keepends=True)
        if not ln.startswith(b"INSERT INTO `customers`")
    ]
    shop_dump.write_bytes(b"".join(lines))
    assert main(["sql", str(shop_dump), "--save-manifest", str(cur)]) == 0
    capsys.readouterr()

    assert main(["diff", str(base), str(cur)]) == 1
    out = capsys.readouterr().out
    assert "FAIL  row_counts" in out
    assert "customers 4 -> 0" in out

    assert main(["diff", str(base), str(cur), "--ignore-table", "customers", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True


def test_manifest_saved_for_failed_backup(tmp_path: Path, shop_dump: Path) -> None:
    shop_dump.write_bytes(shop_dump.read_bytes()[:3000])
    m = tmp_path / "m.json"
    assert main(["sql", str(shop_dump), "--save-manifest", str(m)]) == 1
    data = json.loads(m.read_text())
    assert data["verified_ok"] is False
    assert data["checks"]["footer"] == "fail"


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["frobnicate"],
        ["sqlite"],
        ["sql", "x.sql", "--sha256", "nothex"],
        ["sql", "x.sql", "--max-age-hours", "-1"],
        ["sql", "x.sql", "--docker", "mysql:8", "--mysql-url", "mysql://u@h/"],
        ["sql", "x.sql", "--restore"],
        ["verify-dir", "."],
    ],
)
def test_usage_errors_exit_2(
    argv: list[str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("BAKPROBE_MYSQL_URL", raising=False)
    try:
        code = main(argv)
    except SystemExit as exc:  # argparse exits on its own
        code = exc.code  # type: ignore[assignment]
    assert code == 2


def test_diff_missing_manifest_exit_2(tmp_path: Path) -> None:
    assert main(["diff", str(tmp_path / "a.json"), str(tmp_path / "b.json")]) == 2


def test_verify_dir_bad_config_exit_2(tmp_path: Path) -> None:
    cfg = tmp_path / "c.toml"
    cfg.write_text("[[backup]]\nname = 'x'\n")
    assert main(["verify-dir", str(tmp_path), "--config", str(cfg)]) == 2


def test_verify_dir_cli(
    tmp_path: Path, healthy_db: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    backups = tmp_path / "b"
    backups.mkdir()
    healthy_db.rename(backups / "app.db")
    cfg = tmp_path / "bakprobe.toml"
    cfg.write_text('[[backup]]\nname = "app"\npattern = "*.db"\nmax_age_hours = 24\n')
    assert main(["verify-dir", str(backups), "-c", str(cfg)]) == 0
    assert "RESULT: PASS" in capsys.readouterr().out

    age_file(backups / "app.db", 30)
    assert main(["verify-dir", str(backups), "-c", str(cfg), "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["ok"] is False
    assert data["results"][0]["report"]["checks"][-1]["name"] != ""


def test_python_m_entry_point(healthy_db: Path) -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "bakprobe", "sqlite", str(healthy_db), "-q"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.startswith("PASS")
