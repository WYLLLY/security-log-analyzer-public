import io
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from test_cli import LINE
from typer.testing import CliRunner

from security_log_analyzer.analysis import DigestReader, analyze_files
from security_log_analyzer.cli import app
from security_log_analyzer.config import RuleConfig
from security_log_analyzer.reporting import write_json
from security_log_analyzer.timestamps import TimestampContext


def test_changed_source_is_fatal_and_no_publication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "source"
    path.write_text(LINE)
    destination = tmp_path / "report.json"
    original = DigestReader.readline

    def mutate(self: DigestReader, size: int = -1) -> bytes:
        data = original(self, size)
        with path.open("ab") as stream:
            stream.write(b"x")
        return data

    monkeypatch.setattr(DigestReader, "readline", mutate)
    result = CliRunner().invoke(app, ["analyze", str(path), "--json-output", str(destination)])
    assert result.exit_code == 2 and result.stdout == ""
    assert not destination.exists() and not list(tmp_path.glob(".sla-*"))


def test_publish_failure_cleans_temporary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "source"
    path.write_text(LINE)
    destination = tmp_path / "report.json"

    def fail(*args: Any, **kwargs: Any) -> None:
        raise OSError("simulated write/publication error")

    monkeypatch.setattr(os, "link", fail)
    result = CliRunner().invoke(app, ["analyze", str(path), "--json-output", str(destination)])
    assert result.exit_code == 2 and result.stdout == ""
    assert not destination.exists() and not list(tmp_path.glob(".sla-*"))


def test_publication_race_preserves_winner(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "source"
    path.write_text(LINE)
    destination = tmp_path / "report.json"
    original = os.link

    def race(source: Any, target: Any, **kwargs: Any) -> None:
        destination.write_text("winner")
        original(source, target, **kwargs)

    monkeypatch.setattr(os, "link", race)
    result = CliRunner().invoke(app, ["analyze", str(path), "--json-output", str(destination)])
    assert result.exit_code == 2 and destination.read_text() == "winner"
    assert not list(tmp_path.glob(".sla-*"))


def test_permission_denied_input(tmp_path: Path) -> None:
    path = tmp_path / "source"
    path.write_text(LINE)
    path.chmod(0)
    try:
        result = CliRunner().invoke(app, ["analyze", str(path), "--format", "json"])
        assert result.exit_code == 2 and result.stdout == ""
    finally:
        path.chmod(0o600)


def test_output_failure_does_not_leak_spool(tmp_path: Path) -> None:
    path = tmp_path / "source"
    path.write_text(LINE)
    with analyze_files([path], RuleConfig(), TimestampContext()) as report:
        spool = report.alerts

        class FailingWriter:
            def write(self, value: str) -> int:
                raise OSError("disk full")

        with pytest.raises(OSError):
            write_json(report, FailingWriter())
    assert spool.closed


def test_source_byte_budget_excludes_unbounded_appends() -> None:
    stream = io.BytesIO(b"first\nsecond\n")
    reader = DigestReader(stream, 6)
    assert reader.readline(65537) == b"first\n"
    assert reader.readline(65537) == b""


def test_installed_module_and_entrypoint(tmp_path: Path) -> None:
    module = subprocess.run(
        [sys.executable, "-I", "-m", "security_log_analyzer", "--version"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert module.returncode == 0 and module.stdout.strip() == "0.1.0"
    entry = Path(sys.executable).with_name("security-log-analyzer")
    result = subprocess.run(
        [str(entry), "--version"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 0 and result.stdout.strip() == "0.1.0"
