"""Reproducible large-file workload; no real-world detection accuracy claim."""

import argparse
import json
import platform
import resource
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from security_log_analyzer.analysis import analyze_files
from security_log_analyzer.config import RuleConfig
from security_log_analyzer.reporting import write_json
from security_log_analyzer.timestamps import TimestampContext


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

    origin = datetime(2026, 11, 5, 10, tzinfo=UTC)
    with path.open("w") as stream:
        for index in range(count):
            group, slot = divmod(index, 50)
            stamp = origin + timedelta(seconds=group * 1200 + slot)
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
            summary = report.metadata["summary"]
            assert isinstance(summary, dict) and summary["events"] == args.lines
            assert summary["alerts_by_rule"] == expected
            assert summary["alerts"] == sum(expected.values())
            assert report.exit_code == bool(expected) and report.metadata["complete"]
        elapsed = perf_counter() - started
        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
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
            "limitations": (
                "Synthetic workload limited to the selected profile; "
                "not a universal performance or accuracy guarantee"
            ),
        }
    with args.output.open("x") as output:
        json.dump(metrics, output, indent=2)
        output.write("\n")
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
