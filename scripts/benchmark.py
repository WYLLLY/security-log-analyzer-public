"""Reproducible large-file workload; no real-world detection accuracy claim."""

import argparse
import json
import platform
import resource
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from security_log_analyzer.analysis import analyze_files
from security_log_analyzer.config import RuleConfig
from security_log_analyzer.reporting import write_json
from security_log_analyzer.timestamps import TimestampContext


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lines", type=int, default=1000000)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.lines < 1:
        parser.error("--lines must be positive")
    with TemporaryDirectory(prefix="sla-benchmark-") as directory:
        source = Path(directory) / "synthetic.log"
        line = (
            "2026-11-05T10:00:00Z srv sshd[1]: Accepted publickey "
            "for alice from 198.51.100.1 port 22 ssh2\n"
        )
        with source.open("w") as stream:
            for _ in range(args.lines):
                stream.write(line)
        started = perf_counter()
        with analyze_files([source], RuleConfig(), TimestampContext()) as report:
            with (Path(directory) / "report.json").open("w") as output:
                write_json(report, output)
            summary = report.metadata["summary"]
            assert isinstance(summary, dict) and summary["events"] == args.lines
            assert report.exit_code == 0 and report.metadata["complete"]
        elapsed = perf_counter() - started
        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        metrics = {
            "workload": "accepted-publickey, one host/account, equal UTC timestamps",
            "python": sys.version,
            "platform": platform.platform(),
            "lines": args.lines,
            "input_bytes": source.stat().st_size,
            "seconds": elapsed,
            "lines_per_second": args.lines / elapsed,
            "process_peak_rss_bytes": rss if sys.platform == "darwin" else rss * 1024,
            "events": args.lines,
            "alerts": 0,
            "limitations": (
                "Single bounded-state benign workload; "
                "not a universal performance or accuracy guarantee"
            ),
        }
    with args.output.open("x") as output:
        json.dump(metrics, output, indent=2)
        output.write("\n")
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
