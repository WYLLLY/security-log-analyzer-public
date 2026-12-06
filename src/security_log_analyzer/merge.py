"""Deterministic, bounded merging of already-sorted normalized sources."""

from collections.abc import Iterable, Iterator
from datetime import datetime
from heapq import merge

from security_log_analyzer.models import Event


class OrderingError(ValueError):
    """A source violates the chronological input contract."""


def merge_events(sources: Iterable[Iterable[Event]]) -> Iterator[Event]:
    streams: list[Iterable[Event]] = []
    for source in sources:
        if len(streams) >= 32:
            raise ValueError("At most 32 sources are supported")
        streams.append(source)
    seen_sources: set[str] = set()
    ordered = [_ordered(source, seen_sources) for source in streams]
    yield from merge(*ordered, key=lambda event: event.timestamp)


def _ordered(events: Iterable[Event], seen_sources: set[str]) -> Iterator[Event]:
    previous: datetime | None = None
    source_id: str | None = None
    previous_line = 0
    for event in events:
        validate_time(event, previous)
        if source_id is None:
            source_id = event.source_id
            if source_id in seen_sources:
                raise OrderingError("Duplicate source identifier")
            seen_sources.add(source_id)
        if event.source_id != source_id or event.line_number <= previous_line:
            raise OrderingError("Source identity and increasing line numbers are required")
        previous, previous_line = event.timestamp, event.line_number
        yield event


def validate_time(event: Event, previous: datetime | None) -> None:
    if event.timestamp.tzinfo is None or event.timestamp.utcoffset() is None:
        raise OrderingError("Timezone-aware normalized events are required")
    if previous is not None and event.timestamp < previous:
        raise OrderingError("Events must be chronologically sorted")
