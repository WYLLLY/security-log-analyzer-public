import json
import subprocess
import sys
from pathlib import Path


def test_skewed_benchmark_verifies_expected_alerts(tmp_path: Path) -> None:
    script = Path(__file__).parents[1] / "scripts" / "benchmark.py"
    output = tmp_path / "benchmark.json"
    result = subprocess.run(
        [
            sys.executable,
            str(script),
            "--profile",
            "skewed",
            "--lines",
            "100",
            "--output",
            str(output),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    metrics = json.loads(output.read_text())
    assert metrics["events"] == 100
    assert metrics["alerts"] == 4
    assert metrics["alert_counts"] == {"SSH-001": 2, "SSH-002": 2}
