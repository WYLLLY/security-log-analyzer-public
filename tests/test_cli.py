import hashlib
import json
import os
import socket
import subprocess
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from security_log_analyzer.cli import app

runner = CliRunner()
FIXTURES = Path(__file__).parent / "fixtures"
LINE = (
    "2026-11-05T10:00:00Z srv sshd[1]: Failed password for alice from 198.51.100.1 port 22 ssh2\n"
)


def run_json(path: Path, *options: str) -> tuple[int, dict[str, Any]]:
    result = runner.invoke(app, ["analyze", str(path), "--format", "json", *options])
    assert result.stdout.startswith("{"), (result.output, result.exception)
    return result.exit_code, json.loads(result.stdout)


def test_successful_report_and_determinism() -> None:
    path = FIXTURES / "detection-positive.log"
    code, report = run_json(path)
    assert code == 1
    assert report["schema_version"] == "1.0" and report["complete"] is True
    assert report["ruleset_version"] == "1.0"
    assert report["inputs"][0]["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert report["summary"]["events"] == 11 and report["summary"]["alerts"] == 3
    assert [a["rule_id"] for a in report["alerts"]] == ["SSH-002", "SSH-001", "SSH-003"]
    alert = report["alerts"][-1]
    assert alert["evidence"][-1]["outcome"] == "success"
    assert alert["evidence"][-1]["event_id"] == "src-001:11"
    assert alert["detected_at"] == "2026-11-05T10:00:10.000000Z"
    arguments = ["analyze", str(path), "--format", "json"]
    assert runner.invoke(app, arguments).stdout == runner.invoke(app, arguments).stdout


def test_benign_legacy_and_effective_config() -> None:
    code, report = run_json(FIXTURES / "benign.log", "--year", "2026", "--timezone", "UTC")
    assert code == 0 and report["complete"]
    assert report["summary"]["ignored"] == 3
    assert report["effective_config"]["year"] == 2026
    assert report["effective_config"]["failures_window"] == 300
    assert report["alerts"] == []


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"system noise\n",
        b"\xff\n",
        (LINE + "2026-11-05T10:00:01Z srv sshd[1]: unknown\n").encode(),
    ],
)
def test_partial_inputs(tmp_path: Path, content: bytes) -> None:
    path = tmp_path / "partial.log"
    path.write_bytes(content)
    code, report = run_json(path)
    assert code == 3 and not report["complete"]
    assert report["diagnostics"]["total"] >= 1


def test_partial_with_alerts_and_capped_diagnostics(tmp_path: Path) -> None:
    path = tmp_path / "partial.log"
    path.write_bytes((FIXTURES / "detection-positive.log").read_bytes() + b"\xff\n" * 25)
    code, report = run_json(path)
    assert code == 3 and report["summary"]["alerts"] == 3
    assert report["diagnostics"]["total"] == 25
    assert len(report["diagnostics"]["examples"]) == 20 and report["diagnostics"]["truncated"]


def test_terminal_and_optional_json_file(tmp_path: Path) -> None:
    output = tmp_path / "report.json"
    result = runner.invoke(
        app, ["analyze", str(FIXTURES / "detection-positive.log"), "--json-output", str(output)]
    )
    assert result.exit_code == 1
    report = json.loads(output.read_text())
    for alert in report["alerts"]:
        assert alert["rule_id"] in result.stdout
    assert "src-001:11" in result.stdout and "Complete" in result.stdout


@pytest.mark.parametrize(
    "options",
    [
        ["--failures-threshold", "1"],
        ["--failures-window", "0"],
        ["--max-active-events", "2"],
        ["--timezone", "not/a/zone"],
        ["--year", "0"],
        ["--format", "xml"],
    ],
)
def test_bad_options_are_errors(options: list[str]) -> None:
    result = runner.invoke(app, ["analyze", str(FIXTURES / "detection-positive.log"), *options])
    assert result.exit_code == 2
    assert not result.stdout.startswith("{")


def test_missing_context_is_fatal() -> None:
    result = runner.invoke(app, ["analyze", str(FIXTURES / "benign.log"), "--format", "json"])
    assert result.exit_code == 2 and result.stdout == ""


def test_missing_directory_fifo_are_fatal(tmp_path: Path) -> None:
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    for path in (tmp_path / "absent", tmp_path, fifo):
        result = runner.invoke(app, ["analyze", str(path), "--format", "json"])
        assert result.exit_code == 2 and result.stdout == ""


def test_no_overwrite_or_output_alias(tmp_path: Path) -> None:
    source = tmp_path / "input.log"
    source.write_text(LINE)
    existing = tmp_path / "existing.json"
    existing.write_text("preserve")
    for destination in (source, existing):
        result = runner.invoke(app, ["analyze", str(source), "--json-output", str(destination)])
        assert result.exit_code == 2 and result.stdout == ""
    assert source.read_text() == LINE and existing.read_text() == "preserve"
    result = runner.invoke(
        app, ["analyze", str(source), "--format", "json", "--json-output", str(tmp_path / "unused")]
    )
    assert result.exit_code == 2


def test_duplicate_physical_sources_and_source_limit(tmp_path: Path) -> None:
    path = tmp_path / "source"
    path.write_text(LINE)
    alias = tmp_path / "alias"
    alias.symlink_to(path)
    hardlink = tmp_path / "hardlink"
    os.link(path, hardlink)
    for other in (path, alias, hardlink):
        result = runner.invoke(app, ["analyze", str(path), str(other)])
        assert result.exit_code == 2
    assert runner.invoke(app, ["analyze", *([str(path)] * 33)]).exit_code == 2


def test_unsorted_and_capacity_fail_without_json(tmp_path: Path) -> None:
    path = tmp_path / "source"
    path.write_text(LINE.replace("10:00:00", "10:00:01") + LINE)
    assert runner.invoke(app, ["analyze", str(path), "--format", "json"]).stdout == ""
    path.write_text(LINE * 11)
    result = runner.invoke(
        app, ["analyze", str(path), "--format", "json", "--max-active-events", "10"]
    )
    assert result.exit_code == 2 and result.stdout == ""


def test_control_and_rich_markup_inert(tmp_path: Path) -> None:
    path = tmp_path / "evil\x1b]8;;https:evil\x07.log"
    path.write_text(LINE.replace("alice", "[bold]alice[/bold]") * 2)
    result = runner.invoke(app, ["analyze", str(path), "--failures-threshold", "2"])
    assert result.exit_code == 1
    assert "\x1b" not in result.stdout and "\x07" not in result.stdout
    assert "[bold]alice[/bold]" in result.stdout


def test_logs_never_trigger_shell_or_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("No shell/network allowed")

    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(os, "system", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    source = tmp_path / "source"
    source.write_text(LINE.replace("alice", "$(touch_pwned)") * 10)
    code, report = run_json(source)
    assert code == 1 and report["alerts"][0]["evidence"][0]["username"] == "$(touch_pwned)"


def test_version_and_help() -> None:
    assert "0.1.0" in runner.invoke(app, ["--version"]).stdout
    assert runner.invoke(app, ["--help"]).exit_code == 0
    assert runner.invoke(app, ["analyze", "--help"]).exit_code == 0


def test_truncated_terminal_still_shows_full_period_and_trigger(tmp_path: Path) -> None:
    path = tmp_path / "long-series.log"
    path.write_text("".join(LINE.replace("10:00:00", f"10:00:{i:02}") for i in range(30)))
    code, report = run_json(path, "--failures-threshold", "30")
    assert code == 1
    alert = report["alerts"][0]
    assert alert["evidence_truncated"]
    result = runner.invoke(app, ["analyze", str(path), "--failures-threshold", "30"])
    assert result.exit_code == 1
    for field in ("detected_at", "first_event_at", "last_event_at", "trigger_event_id"):
        assert alert[field] in result.stdout


def test_garbled_timestamp_is_partial_without_legacy_context(tmp_path: Path) -> None:
    path = tmp_path / "mixed.log"
    path.write_text(LINE + LINE.replace("2026-11-05T10:00:00Z", "garbage"))
    code, report = run_json(path)
    assert code == 3 and report["complete"] is False
    assert report["summary"]["events"] == 1
    assert report["diagnostics"]["by_code"] == {"invalid_timestamp": 1}
