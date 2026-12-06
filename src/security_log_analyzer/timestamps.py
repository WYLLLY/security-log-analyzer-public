"""Explicit timestamp context; never consult wall clock or file metadata."""

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

MONTHS = {
    name: index
    for index, name in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1
    )
}
LEGACY = re.compile(r"([A-Z][a-z]{2}) +([0-9]{1,2}) ([0-9]{2}):([0-9]{2}):([0-9]{2})")
MODERN = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})"
)


class ContextError(ValueError):
    """Missing or invalid caller-supplied legacy time context."""


class TimestampError(ValueError):
    """An unusable timestamp in a log line."""


@dataclass(frozen=True, slots=True)
class TimestampContext:
    year: int | None = None
    timezone: str | None = None


DEFAULT_CONTEXT = TimestampContext()


def parse_timestamp(text: str, context: TimestampContext) -> datetime:
    try:
        if text[:1].isdigit():
            if not MODERN.fullmatch(text) or text.endswith("-00:00"):
                raise TimestampError("Invalid or incomplete RFC 3339 timestamp")
            offset = text[-6:]
            if offset[:1] in ("+", "-") and (int(offset[1:3]) > 23 or int(offset[4:]) > 59):
                raise TimestampError("Invalid UTC offset")
            return datetime.fromisoformat(text).astimezone(UTC)
        match = LEGACY.fullmatch(text)
        if match is None or match[1] not in MONTHS:
            raise TimestampError("Invalid traditional timestamp")
        if context.year is None or context.timezone is None:
            raise ContextError("Legacy timestamps require explicit year and timezone")
        if not 1 <= context.year <= 9999:
            raise ContextError("Year must be between 1 and 9999")
        try:
            zone = ZoneInfo(context.timezone)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ContextError("Unknown IANA timezone") from exc
        local = datetime(
            context.year,
            MONTHS[match[1]],
            int(match[2]),
            int(match[3]),
            int(match[4]),
            int(match[5]),
        )
        candidates = {
            aware.astimezone(UTC)
            for fold in (0, 1)
            if (aware := local.replace(tzinfo=zone, fold=fold))
            .astimezone(UTC)
            .astimezone(zone)
            .replace(tzinfo=None)
            == local
        }
        if len(candidates) != 1:
            raise TimestampError("Ambiguous or nonexistent local time; use explicit RFC 3339")
        return candidates.pop()
    except ContextError, TimestampError:
        raise
    except (ValueError, OverflowError) as exc:
        raise TimestampError("Invalid timestamp value") from exc
