import tracemalloc
from pathlib import Path

from test_cli import LINE

from security_log_analyzer.analysis import analyze_files
from security_log_analyzer.config import RuleConfig
from security_log_analyzer.reporting import write_json
from security_log_analyzer.timestamps import TimestampContext


class DiscardWriter:
    def __init__(self) -> None:
        self.largest = 0

    def write(self, text: str) -> int:
        self.largest = max(self.largest, len(text))
        return len(text)


def test_memory_constant_for_ten_and_hundred_thousand_lines(tmp_path: Path) -> None:
    peaks = []
    for size in (10000, 100000):
        path = tmp_path / f"{size}.log"
        with path.open("w") as stream:
            for _ in range(size):
                stream.write(LINE.replace("Failed password", "Accepted publickey"))
        tracemalloc.start()
        with analyze_files([path], RuleConfig(), TimestampContext()) as report:
            sink = DiscardWriter()
            write_json(report, sink)
            assert report.metadata["complete"] and report.exit_code == 0
            summary = report.metadata["summary"]
            assert isinstance(summary, dict) and summary["events"] == size
            assert sink.largest < 10000
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        peaks.append(peak)
    assert peaks[1] - peaks[0] < 10 * 1024 * 1024


def test_many_alerts_are_rendered_in_bounded_chunks(tmp_path: Path) -> None:
    from datetime import UTC, datetime, timedelta

    path = tmp_path / "alerts.log"
    with path.open("w") as stream:
        for i in range(4000):
            timestamp = datetime(2026, 1, 1, tzinfo=UTC) + timedelta(
                seconds=(i // 2) * 1000 + i % 2
            )
            stream.write(LINE.replace("2026-11-05T10:00:00Z", timestamp.isoformat()))
    with analyze_files([path], RuleConfig(failures_threshold=2), TimestampContext()) as report:
        sink = DiscardWriter()
        write_json(report, sink)
        summary = report.metadata["summary"]
        assert isinstance(summary, dict) and summary["alerts"] == 2000
        assert sink.largest < 10000
