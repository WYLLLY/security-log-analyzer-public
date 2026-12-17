"""Reproducible large-file workload; no real-world detection accuracy claim."""

import argparse
import json
import platform
import resource
import sys
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter, perf_counter_ns

from security_log_analyzer.analysis import analyze_files
from security_log_analyzer.config import RuleConfig
from security_log_analyzer.engine import detect
from security_log_analyzer.models import AuthMethod, Event, EventType, Outcome
from security_log_analyzer.reporting import write_json
from security_log_analyzer.timestamps import TimestampContext

ORIGIN = datetime(2026, 11, 5, 10, tzinfo=UTC)


def verify(condition: bool, detail: str) -> None:
    if not condition:
        raise RuntimeError(f"Benchmark oracle failed: {detail}")


def stamp_json(stamp: datetime) -> str:
    return stamp.isoformat(timespec="microseconds").replace("+00:00", "Z")


def verify_skewed_alerts(alerts: Iterator[str], count: int) -> None:
    for group, base in enumerate(range(0, count, 50)):
        first = ORIGIN + timedelta(seconds=group * 1200)
        host = f"host{group % 2}"
        ip = f"198.51.100.{1 + group % 2}"
        for rule, crossing, slots, distinct, window in (
            ("SSH-001", 10, range(10), 1, 300),
            ("SSH-002", 44, (0, 40, 41, 42, 43), 5, 600),
        ):
            if base + crossing > count:
                continue
            line = next(alerts, None)
            if line is None:
                raise RuntimeError(f"Benchmark oracle failed: missing {rule} for group {group}")
            observed = json.loads(line)
            trigger = f"src-001:{base + crossing}"
            last = stamp_json(first + timedelta(seconds=crossing - 1))
            expected = {
                "rule_id": rule,
                "alert_id": f"{rule}:{trigger}",
                "trigger_event_id": trigger,
                "host": host,
                "source_ip": ip,
                "username": None,
                "detected_at": last,
                "first_event_at": stamp_json(first),
                "last_event_at": last,
                "window_seconds": window,
                "threshold": 10 if rule == "SSH-001" else 5,
                "failure_count": crossing,
                "distinct_user_count": distinct,
                "evidence_total": crossing,
                "evidence_truncated": len(slots) < crossing,
            }
            verify(
                isinstance(observed, dict)
                and all(observed.get(key) == value for key, value in expected.items()),
                f"metadata for {rule} group {group}",
            )
            expected_evidence = [
                {
                    "source_id": "src-001",
                    "line_number": base + slot + 1,
                    "event_id": f"src-001:{base + slot + 1}",
                    "timestamp": stamp_json(first + timedelta(seconds=slot)),
                    "host": host,
                    "source_ip": ip,
                    "username": "alice" if slot < 40 else f"user{slot}",
                    "outcome": "failure",
                    "event_type": "authentication_failure",
                    "method": "password",
                    "invalid_user": False,
                    "port": 22,
                    "pid": 1,
                }
                for slot in slots
            ]
            verify(observed["evidence"] == expected_evidence, f"evidence for {rule} group {group}")
    verify(next(alerts, None) is None, "unexpected trailing alert")


def skew_crossings(repeats: int, trials: int = 3) -> dict[str, int]:
    """Measure one detector threshold crossing in isolation from parsing and serialization."""
    started = 0

    def events() -> Iterator[Event]:
        nonlocal started
        for index in range(repeats + 4):
            event = Event(
                "src-001",
                index + 1,
                ORIGIN + timedelta(microseconds=index),
                "host0",
                "198.51.100.1",
                "alice" if index < repeats else f"user{index - repeats}",
                Outcome.FAILURE,
                EventType.FAILURE,
                AuthMethod.PASSWORD,
                False,
                22,
                1,
            )
            if index == repeats + 3:
                started = perf_counter_ns()
            yield event

    durations = []
    for _ in range(trials):
        rules = []
        for alert in detect(events()):
            if alert.rule_id == "SSH-002":
                durations.append(perf_counter_ns() - started)
                verify(alert.failure_count == repeats + 4, "crossing failure count")
                verify(
                    tuple(event.line_number for event in alert.evidence)
                    == (1, *range(repeats + 1, repeats + 5)),
                    "crossing evidence did not keep first event per user",
                )
            rules.append(alert.rule_id)
        verify(rules == ["SSH-001", "SSH-002"], "isolated crossing alerts")
    return {"active_failures": repeats + 4, "samples": trials, "peak_ns": max(durations)}


def write_workload(path: Path, count: int, profile: str) -> dict[str, int]:
    if profile == "benign":
        line = (
            "2026-11-05T10:00:00Z srv sshd[1]: Accepted publickey "
            "for alice from 198.51.100.1 port 22 ssh2\n"
        )
        with path.open("w") as stream:
            for _ in range(count):
                stream.write(line)
        return {}

    with path.open("w") as stream:
        for index in range(count):
            group, slot = divmod(index, 50)
            stamp = ORIGIN + timedelta(seconds=group * 1200 + slot)
            user = "alice" if slot < 40 else f"user{slot}"
            stream.write(
                f"{stamp.isoformat()} host{group % 2} sshd[1]: Failed password "
                f"for {user} from 198.51.100.{1 + group % 2} port 22 ssh2\n"
            )
    # Each full batch crosses ten failures at event ten and five distinct
    # accounts at event forty-four. Groups are separated by every rule window.
    groups, remainder = divmod(count, 50)
    return {
        rule: total
        for rule, total in (
            ("SSH-001", groups + (remainder >= 10)),
            ("SSH-002", groups + (remainder >= 44)),
        )
        if total
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=["benign", "skewed"], default="benign")
    parser.add_argument("--lines", type=int, default=1000000)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.lines < 1:
        parser.error("--lines must be positive")
    with TemporaryDirectory(prefix="sla-benchmark-") as directory:
        source = Path(directory) / "synthetic.log"
        expected = write_workload(source, args.lines, args.profile)
        started = perf_counter()
        with analyze_files([source], RuleConfig(), TimestampContext()) as report:
            with (Path(directory) / "report.json").open("w") as output:
                write_json(report, output)
            elapsed = perf_counter() - started
            rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            summary = report.metadata["summary"]
            if not isinstance(summary, dict):
                raise RuntimeError("Benchmark oracle failed: expected summary object")
            verify(summary.get("events") == args.lines, "events")
            verify(summary.get("alerts_by_rule") == expected, "counts by rule")
            verify(summary.get("alerts") == sum(expected.values()), "total alerts")
            verify(
                report.exit_code == int(bool(expected)) and report.metadata["complete"] is True,
                "exit status and completeness",
            )
            report.alerts.seek(0)
            if args.profile == "skewed":
                verify_skewed_alerts(iter(report.alerts), args.lines)
        crossings = (
            [skew_crossings(repeats) for repeats in (40, 1000, 10000)]
            if args.profile == "skewed"
            else []
        )
        metrics = {
            "workload": (
                "accepted-publickey, one host/account, equal UTC timestamps"
                if args.profile == "benign"
                else "failed passwords, skewed usernames, alternating sources and separated windows"
            ),
            "python": sys.version,
            "platform": platform.platform(),
            "lines": args.lines,
            "input_bytes": source.stat().st_size,
            "seconds": elapsed,
            "lines_per_second": args.lines / elapsed,
            "process_peak_rss_bytes": rss if sys.platform == "darwin" else rss * 1024,
            "events": args.lines,
            "alerts": sum(expected.values()),
            "alert_counts": expected,
            "ssh_002_crossing_latency": crossings,
            "limitations": (
                "Synthetic workload limited to the selected profile; "
                "SSH-002 peak is the maximum of three isolated crossing samples, "
                "excluding parsing and serialization; not a universal performance guarantee"
            ),
        }
    with args.output.open("x") as output:
        json.dump(metrics, output, indent=2)
        output.write("\n")
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
