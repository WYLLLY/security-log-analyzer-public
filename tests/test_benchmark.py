import json
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / "scripts" / "benchmark.py"


@pytest.mark.parametrize(
    ("lines", "expected"),
    [(43, {"SSH-001": 1}), (44, {"SSH-001": 1, "SSH-002": 1}), (100, {"SSH-001": 2, "SSH-002": 2})],
)
def test_skewed_benchmark_verifies_expected_alerts(
    tmp_path: Path, lines: int, expected: dict[str, int]
) -> None:
    output = tmp_path / "benchmark.json"
    result = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--profile",
            "skewed",
            "--lines",
            str(lines),
            "--output",
            str(output),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    metrics = json.loads(output.read_text())
    assert metrics["events"] == lines
    assert metrics["alerts"] == sum(expected.values())
    assert metrics["alert_counts"] == expected
    crossings = metrics["ssh_002_crossing_latency"]
    assert [row["active_failures"] for row in crossings] == [44, 1004, 10004]
    assert all(row["samples"] == 3 and row["peak_ns"] > 0 for row in crossings)


def test_optimized_python_still_rejects_bad_evidence() -> None:
    # Preserve legitimate metadata; mutate one evidence row after serialization.
    program = """
import json
import runpy
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
ns = runpy.run_path(sys.argv[1])
with TemporaryDirectory() as directory:
    path = Path(directory) / "synthetic.log"
    ns["write_workload"](path, 44, "skewed")
    with ns["analyze_files"]([path], ns["RuleConfig"](), ns["TimestampContext"]()) as report:
        alerts = [json.loads(line) for line in report.alerts]
        alerts[-1]["evidence"][0]["username"] = "incorrect"
        ns["verify_skewed_alerts"](iter(map(json.dumps, alerts)), 44)
"""
    result = subprocess.run(
        [sys.executable, "-O", "-c", program, str(SCRIPT)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
    assert "Benchmark oracle failed: evidence for SSH-002 group 0" in result.stderr
