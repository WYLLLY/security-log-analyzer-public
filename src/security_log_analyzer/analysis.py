"""Streaming orchestration and source integrity; no presentation logic."""

import hashlib
import json
import os
import stat
from collections import Counter
from collections.abc import Iterator, Sequence
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from tempfile import TemporaryFile
from typing import BinaryIO, TextIO

from security_log_analyzer import __version__
from security_log_analyzer.config import RuleConfig
from security_log_analyzer.engine import detect
from security_log_analyzer.merge import merge_events
from security_log_analyzer.models import Diagnostic, Event
from security_log_analyzer.reader import InputError, iter_records_from_stream
from security_log_analyzer.reporting import Json, alert_json, to_json
from security_log_analyzer.rules import RULESET_VERSION
from security_log_analyzer.timestamps import TimestampContext

MAX_INPUT_BYTES = 1024**3
MAX_REPORT_BYTES = 128 * 1024**2


class DigestReader:
    def __init__(self, stream: BinaryIO, size: int) -> None:
        self.stream = stream
        self.remaining = size
        self.digest = hashlib.sha256()

    def readline(self, size: int = -1) -> bytes:
        if size <= 0:
            raise ValueError("A bounded read is required")
        if self.remaining == 0:
            return b""
        data = self.stream.readline(min(size, self.remaining))
        self.remaining -= len(data)
        self.digest.update(data)
        return data


@dataclass(slots=True)
class Statistics:
    lines: int = 0
    events: int = 0
    ignored: int = 0
    alerts: int = 0
    alerts_by_rule: Counter[str] = field(default_factory=Counter)
    diagnostic_counts: Counter[str] = field(default_factory=Counter)
    examples: list[Json] = field(default_factory=list)

    def diagnostic(self, item: Diagnostic) -> None:
        self.diagnostic_counts[item.code] += 1
        if len(self.examples) < 20:
            self.examples.append(to_json(item))


@dataclass(slots=True)
class AnalysisReport:
    metadata: dict[str, Json]
    alerts: TextIO
    exit_code: int


def _identity(value: os.stat_result) -> tuple[int, int, int, int, int]:
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def _events(
    reader: DigestReader, source: str, context: TimestampContext, stats: Statistics
) -> Iterator[Event]:
    for record in iter_records_from_stream(reader, source, context):
        stats.lines += 1
        if isinstance(record, Event):
            stats.events += 1
            yield record
        elif isinstance(record, Diagnostic):
            stats.diagnostic(record)
        else:
            stats.ignored += 1


@contextmanager
def analyze_files(
    paths: Sequence[Path], config: RuleConfig, context: TimestampContext
) -> Iterator[AnalysisReport]:
    if not 1 <= len(paths) <= 32:
        raise InputError("Provide between 1 and 32 files")
    with ExitStack() as stack:
        streams: list[tuple[Path, BinaryIO, os.stat_result, DigestReader]] = []
        seen: set[tuple[int, int]] = set()
        total_input_bytes = 0
        for path in paths:
            descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
            stream = stack.enter_context(os.fdopen(descriptor, "rb"))
            initial = os.fstat(stream.fileno())
            if not stat.S_ISREG(initial.st_mode):
                raise InputError("All sources must be regular files")
            identity = (initial.st_dev, initial.st_ino)
            if identity in seen:
                raise InputError("Duplicate physical input file")
            total_input_bytes += initial.st_size
            if total_input_bytes > MAX_INPUT_BYTES:
                raise InputError("Input byte budget exceeded; analyze smaller batches")
            seen.add(identity)
            streams.append((path, stream, initial, DigestReader(stream, initial.st_size)))
        spool = stack.enter_context(TemporaryFile(mode="w+", encoding="utf-8"))
        stats = Statistics()
        sources = [
            _events(reader, f"src-{i:03}", context, stats)
            for i, (_, _, _, reader) in enumerate(streams, 1)
        ]
        report_bytes = 0
        for alert in detect(merge_events(sources), config):
            stats.alerts += 1
            stats.alerts_by_rule[alert.rule_id] += 1
            line = json.dumps(alert_json(alert), sort_keys=True, ensure_ascii=True) + "\n"
            report_bytes += len(line)  # ensure_ascii=True makes character and byte counts equal.
            if report_bytes > MAX_REPORT_BYTES:
                raise InputError("Report byte budget exceeded; analyze smaller batches")
            spool.write(line)
        inputs: list[Json] = []
        for i, (path, opened_stream, initial, reader) in enumerate(streams, 1):
            if (
                reader.remaining
                or _identity(initial) != _identity(os.fstat(opened_stream.fileno()))
                or _identity(initial) != _identity(path.stat())
            ):
                raise InputError("Source changed during analysis")
            inputs.append(
                {"source_id": f"src-{i:03}", "path": str(path), "sha256": reader.digest.hexdigest()}
            )
        if stats.events == 0:
            stats.diagnostic(
                Diagnostic("analysis", 0, "no_supported_events", "No supported SSH events found")
            )
        count = sum(stats.diagnostic_counts.values())
        config_json = to_json(config)
        assert isinstance(config_json, dict)
        config_json.update({"year": context.year, "timezone": context.timezone})
        metadata: dict[str, Json] = {
            "schema_version": "1.0",
            "tool_version": __version__,
            "ruleset_version": RULESET_VERSION,
            "complete": count == 0,
            "inputs": inputs,
            "effective_config": config_json,
            "summary": {
                "lines": stats.lines,
                "events": stats.events,
                "ignored": stats.ignored,
                "alerts": stats.alerts,
                "alerts_by_rule": dict(stats.alerts_by_rule),
            },
            "diagnostics": {
                "total": count,
                "by_code": dict(stats.diagnostic_counts),
                "examples": stats.examples,
                "truncated": count > len(stats.examples),
            },
        }
        spool.seek(0)
        yield AnalysisReport(metadata, spool, 3 if count else (1 if stats.alerts else 0))
