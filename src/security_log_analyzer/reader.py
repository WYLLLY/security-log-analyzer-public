"""Bounded local file reading, separate from SSH normalization."""

import os
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import Protocol

from security_log_analyzer.models import Diagnostic, ParseResult
from security_log_analyzer.parser import parse_line
from security_log_analyzer.timestamps import DEFAULT_CONTEXT, TimestampContext


class InputError(OSError):
    """A source cannot be safely analyzed as a static regular file."""


class LineReader(Protocol):
    def readline(self, size: int = -1) -> bytes: ...


def iter_records_from_stream(
    stream: LineReader,
    source_id: str,
    context: TimestampContext = DEFAULT_CONTEXT,
    max_line_bytes: int = 65536,
) -> Iterator[ParseResult]:
    if max_line_bytes < 1:
        raise ValueError("Line byte limit must be positive")
    line_number = 0
    while data := stream.readline(max_line_bytes + 1):
        line_number += 1
        if len(data) > max_line_bytes:
            while not data.endswith(b"\n"):
                data = stream.readline(max_line_bytes + 1)
                if not data:
                    break
            yield Diagnostic(source_id, line_number, "line_too_long", "Line exceeds byte limit")
            continue
        try:
            text = data.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            yield Diagnostic(source_id, line_number, "invalid_encoding", "Line is not valid UTF-8")
            continue
        yield parse_line(text, source_id, line_number, context)


def iter_records(
    path: Path,
    source_id: str,
    context: TimestampContext = DEFAULT_CONTEXT,
    max_line_bytes: int = 65536,
) -> Iterator[ParseResult]:
    # Nonblocking open lets us inspect FIFOs without waiting for an absent writer.
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        initial = os.fstat(stream.fileno())
        if not stat.S_ISREG(initial.st_mode):
            raise InputError("Source must be a regular file")
        yield from iter_records_from_stream(stream, source_id, context, max_line_bytes)
        final = os.fstat(stream.fileno())
        current = path.stat()

        def identity(value: os.stat_result) -> tuple[int, int, int, int]:
            return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns)

        if identity(initial) != identity(final) or identity(initial) != identity(current):
            raise InputError("Source changed during analysis")
