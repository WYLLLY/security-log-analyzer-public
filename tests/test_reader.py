import os
import subprocess
import sys
from io import BytesIO
from pathlib import Path

import pytest

from security_log_analyzer.models import Diagnostic, Event, Ignored, Outcome
from security_log_analyzer.reader import InputError, iter_records, iter_records_from_stream
from security_log_analyzer.timestamps import TimestampContext

LINE = (
    b"2026-11-05T10:00:00Z srv sshd[1]: Failed password for alice from 198.51.100.23 port 22 ssh2"
)


class BoundedStream(BytesIO):
    def readline(self, size: int | None = -1) -> bytes:
        assert size is not None and 0 < size <= 65537
        return super().readline(size)

    def read(self, size: int | None = -1) -> bytes:
        raise AssertionError("Global reads forbidden")

    def readlines(self, hint: int | None = -1) -> list[bytes]:
        raise AssertionError("Global reads forbidden")


def test_bounded_stream_recovers_line_numbers() -> None:
    stream = BoundedStream(LINE + b"\r\n" + b"x" * 200000 + b"\n" + b"\xff\n" + LINE)
    records = list(iter_records_from_stream(stream, "src"))
    assert len(records) == 4
    assert isinstance(records[0], Event) and records[0].line_number == 1
    assert isinstance(records[1], Diagnostic) and records[1].code == "line_too_long"
    assert isinstance(records[2], Diagnostic) and records[2].code == "invalid_encoding"
    assert isinstance(records[3], Event) and records[3].line_number == 4


def test_stream_is_lazy() -> None:
    stream = BoundedStream((LINE + b"\n") * 10000)
    records = iter_records_from_stream(stream, "a")
    first = next(records)
    assert isinstance(first, Event)
    assert stream.tell() == len(LINE) + 1


def test_exact_line_limit_and_invalid_limit() -> None:
    assert isinstance(
        next(iter_records_from_stream(BytesIO(LINE), "a", max_line_bytes=len(LINE))), Event
    )
    assert isinstance(
        next(iter_records_from_stream(BytesIO(LINE + b"x"), "a", max_line_bytes=len(LINE))),
        Diagnostic,
    )
    with pytest.raises(ValueError):
        list(iter_records_from_stream(BytesIO(LINE), "a", max_line_bytes=0))


def test_real_files_and_fixtures(tmp_path: Path) -> None:
    path = tmp_path / "ssh.log"
    path.write_bytes(LINE + b"\r\n" + LINE)
    assert [r.line_number for r in iter_records(path, "a") if isinstance(r, Event)] == [1, 2]
    fixtures = Path(__file__).parent / "fixtures"
    benign = list(iter_records(fixtures / "benign.log", "b", TimestampContext(2026, "UTC")))
    assert len(benign) == 5
    assert sum(isinstance(r, Event) and r.outcome == Outcome.FAILURE for r in benign) == 1
    assert sum(isinstance(r, Event) and r.outcome == Outcome.SUCCESS for r in benign) == 1
    assert sum(isinstance(r, Ignored) for r in benign) == 3
    suspicious = list(iter_records(fixtures / "suspicious.log", "s"))
    assert len(suspicious) == 7 and all(isinstance(r, Event) for r in suspicious)
    assert sum(isinstance(r, Event) and r.outcome == Outcome.FAILURE for r in suspicious) == 5


def test_changed_file_is_blocking(tmp_path: Path) -> None:
    path = tmp_path / "ssh.log"
    path.write_bytes(LINE + b"\n" + LINE)
    records = iter_records(path, "a")
    assert isinstance(next(records), Event)
    with path.open("ab") as stream:
        stream.write(b"\n")
    with pytest.raises(InputError):
        list(records)


def test_missing_directory_and_empty(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        list(iter_records(tmp_path / "absent", "a"))
    with pytest.raises(OSError):
        list(iter_records(tmp_path, "a"))
    empty = tmp_path / "empty"
    empty.touch()
    assert list(iter_records(empty, "a")) == []


def test_fifo_is_rejected_without_waiting_for_writer(tmp_path: Path) -> None:
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    script = (
        "import sys; from pathlib import Path; "
        "from security_log_analyzer.reader import iter_records, InputError\n"
        "try: list(iter_records(Path(sys.argv[1]), 'a'))\n"
        "except InputError: sys.exit(0)\n"
        "sys.exit(1)\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", script, str(fifo)], capture_output=True, timeout=2, check=False
    )
    assert completed.returncode == 0, completed.stderr.decode()
