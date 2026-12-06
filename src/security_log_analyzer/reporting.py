"""Bounded, deterministic JSON and inert terminal output."""

import json
import os
import unicodedata
from dataclasses import fields, is_dataclass
from datetime import UTC, datetime
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import TYPE_CHECKING, Protocol

from rich.console import Console
from rich.table import Table
from rich.text import Text

from security_log_analyzer.rules import Alert

if TYPE_CHECKING:
    from security_log_analyzer.analysis import AnalysisReport

type Json = None | bool | int | float | str | list[Json] | dict[str, Json]


class TextWriter(Protocol):
    def write(self, text: str) -> int: ...


def to_json(value: object) -> Json:
    if value is None or isinstance(value, str | bool | int | float):
        return value
    if isinstance(value, datetime):
        return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    if is_dataclass(value) and not isinstance(value, type):
        return {item.name: to_json(getattr(value, item.name)) for item in fields(value)}
    if isinstance(value, list | tuple):
        return [to_json(item) for item in value]
    if isinstance(value, dict):
        return {str(key): to_json(item) for key, item in value.items()}
    raise TypeError("Unsupported report value")


def alert_json(alert: Alert) -> dict[str, Json]:
    result = to_json(alert)
    assert isinstance(result, dict)
    evidence: list[Json] = []
    for event in alert.evidence:
        record = to_json(event)
        assert isinstance(record, dict)
        record["event_id"] = event.event_id
        evidence.append(record)
    result.update(
        {
            "alert_id": alert.alert_id,
            "evidence_truncated": alert.evidence_truncated,
            "evidence": evidence,
        }
    )
    return result


def write_json(report: AnalysisReport, stream: TextWriter) -> None:
    stream.write(json.dumps(report.metadata, sort_keys=True, ensure_ascii=True)[:-1])
    stream.write(', "alerts":[')
    report.alerts.seek(0)
    separator = ""
    for line in report.alerts:
        stream.write(separator)
        stream.write(line.rstrip("\n"))
        separator = ","
    stream.write("]}\n")


def publish_json(report: AnalysisReport, destination: Path) -> None:
    temporary: Path | None = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=destination.parent, prefix=".sla-", delete=False
        ) as stream:
            temporary = Path(stream.name)
            write_json(report, stream)
            stream.flush()
            os.fsync(stream.fileno())
        # link is atomic and fails if another process created the target meanwhile.
        os.link(temporary, destination)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def safe_text(value: object) -> str:
    return "".join(
        f"\\u{ord(char):04x}" if unicodedata.category(char) in {"Cc", "Cf", "Cs"} else char
        for char in str(value)
    )


def write_terminal(report: AnalysisReport, console: Console) -> None:
    console.print(
        Text(
            "Security Log Analyzer — " + ("Complete" if report.metadata["complete"] else "Partial")
        )
    )
    summary = report.metadata["summary"]
    assert isinstance(summary, dict)
    table = Table("Metric", "Count")
    for name in ("lines", "events", "ignored", "alerts"):
        table.add_row(name.title(), Text(safe_text(summary[name])))
    console.print(table)
    parameters = report.metadata["effective_config"]
    assert isinstance(parameters, dict)
    console.print(Text("Parameters (windows in seconds):"))
    for name, value in parameters.items():
        display = "not supplied" if value is None else str(value)
        console.print(Text(f"  {name.replace('_', '-')}: " + safe_text(display)))
    inputs = report.metadata["inputs"]
    assert isinstance(inputs, list)
    for item in inputs:
        assert isinstance(item, dict)
        console.print(
            Text("Source " + safe_text(item["source_id"]) + ": " + safe_text(item["path"]))
        )
        console.print(Text("SHA-256: " + safe_text(item["sha256"])))
    diagnostics = report.metadata["diagnostics"]
    assert isinstance(diagnostics, dict)
    console.print(Text("Diagnostics: " + safe_text(diagnostics["total"])))
    examples = diagnostics["examples"]
    assert isinstance(examples, list)
    for item in examples:
        assert isinstance(item, dict)
        console.print(
            Text(
                safe_text(
                    f"  {item['source_id']}:{item['line_number']} {item['code']}: {item['message']}"
                )
            )
        )
    if diagnostics["truncated"]:
        console.print(Text("Additional diagnostics omitted; exact totals are in the JSON report."))
    report.alerts.seek(0)
    for line in report.alerts:
        alert = json.loads(line)
        console.print(
            Text(
                safe_text(
                    f"{alert['severity'].upper()} {alert['rule_id']} — "
                    f"{alert['host']} / {alert['source_ip']} / "
                    f"{alert['username'] or 'all accounts'}"
                )
            )
        )
        console.print(Text(safe_text(alert["explanation"])))
        console.print(Text(safe_text(f"Detected: {alert['detected_at']}")))
        console.print(
            Text(safe_text(f"Observed: {alert['first_event_at']} to {alert['last_event_at']}"))
        )
        console.print(Text(safe_text(f"Trigger: {alert['trigger_event_id']}")))
        for event in alert["evidence"]:
            console.print(
                Text(
                    safe_text(
                        f"  {event['event_id']} {event['timestamp']} "
                        f"{event['outcome']} {event['method']} {event['username']}"
                    )
                )
            )
        console.print(
            Text(
                safe_text(
                    f"Evidence: {len(alert['evidence'])}/{alert['evidence_total']}; "
                    f"truncated={alert['evidence_truncated']}"
                )
            )
        )
