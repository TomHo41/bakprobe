"""Credentials must never appear in output, logs, JSON reports or manifests."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

from bakprobe import SqlOptions, verify_sql_dump
from bakprobe.cli import main
from bakprobe.errors import RestoreError
from bakprobe.mysql_restore import MySQLTarget, RestoreConfig
from bakprobe.redact import RedactingFilter, redact, redact_url, register_secret

SECRET = "Tr0ub4dor&3-horse"
URL = "mysql://backup:Tr0ub4dor%263-horse@db.internal:3306/"


@pytest.mark.parametrize(
    ("text", "leak"),
    [
        ("connect mysql://root:hunter22@10.0.0.5:3306/app failed", "hunter22"),
        ("https://user:tok-abc@hooks.example.com/x", "tok-abc"),
        ("MYSQL_PWD=s3cr3tvalue mysql -uroot", "s3cr3tvalue"),
        ("--password=Pa55word! --host x", "Pa55word!"),
        ('{"password": "jsonsecret"}', "jsonsecret"),
        ("api_key: AKIA0000SECRET", "AKIA0000SECRET"),
    ],
)
def test_pattern_redaction(text: str, leak: str) -> None:
    out = redact(text)
    assert leak not in out
    assert "***" in out


def test_registered_secret_is_redacted_anywhere() -> None:
    register_secret(SECRET)
    msg = f"ERROR 1045 (28000): Access denied for user 'backup' (using password: {SECRET})"
    assert SECRET not in redact(msg)
    # Percent-encoded form (as it appears inside URLs) is masked too.
    assert "Tr0ub4dor%263-horse" not in redact(f"url was {URL}")


def test_redact_url() -> None:
    assert redact_url(URL) == "mysql://backup:***@db.internal:3306/"
    assert redact_url("mysql://h/?password=x&socket=/s") == "mysql://h/?password=***&socket=/s"


def test_logging_filter_redacts() -> None:
    register_secret(SECRET)
    record = logging.LogRecord(
        "bakprobe", logging.ERROR, __file__, 1, "connecting with %s", (URL,), None
    )
    RedactingFilter().filter(record)
    assert SECRET not in record.getMessage()
    assert "Tr0ub4dor%263-horse" not in record.getMessage()


def test_report_json_and_manifest_never_contain_password(
    shop_dump: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def leaky_target(config: RestoreConfig, workdir: Path) -> MySQLTarget:
        # Simulate a client error that echoes the connection string verbatim.
        raise RestoreError(f"Can't connect using {config.mysql_url} (password {SECRET})")

    monkeypatch.setattr("bakprobe.mysql_restore.open_target", leaky_target)
    report = verify_sql_dump(shop_dump, SqlOptions(restore=RestoreConfig(mysql_url=URL)))

    assert not report.ok
    blob = json.dumps(report.to_dict())
    assert SECRET not in blob
    assert "Tr0ub4dor%263-horse" not in blob
    assert "backup:***@db.internal" in blob
    assert report.manifest is not None
    manifest_path = report.manifest.save(tmp_path / "m.json")
    assert SECRET not in manifest_path.read_text()


def test_cli_never_prints_password(
    shop_dump: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def leaky_target(config: RestoreConfig, workdir: Path) -> MySQLTarget:
        raise RestoreError(f"auth failed for {config.mysql_url}: {SECRET}")

    monkeypatch.setattr("bakprobe.mysql_restore.open_target", leaky_target)
    for extra in ([], ["--json"]):
        code = main(["-vv", "sql", str(shop_dump), "--mysql-url", URL, *extra])
        out, err = capsys.readouterr()
        assert code == 1
        assert SECRET not in out + err
        assert "Tr0ub4dor%263-horse" not in out + err


def test_cli_usage_error_does_not_echo_password(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["sql", "x.sql", "--mysql-url", "mysql://u:LeakyPass99@h:bad/"])
    out, err = capsys.readouterr()
    assert code == 2
    assert "LeakyPass99" not in out + err


def test_cli_env_url_used_for_restore(
    shop_dump: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, str | None] = {}

    def capture(config: RestoreConfig, workdir: Path) -> MySQLTarget:
        seen["url"] = config.mysql_url
        raise RestoreError("no server")

    monkeypatch.setattr("bakprobe.mysql_restore.open_target", capture)
    monkeypatch.setenv("BAKPROBE_MYSQL_URL", URL)
    assert main(["sql", str(shop_dump), "--restore"]) == 1
    assert seen["url"] == URL
    out, err = capsys.readouterr()
    assert SECRET not in out + err
