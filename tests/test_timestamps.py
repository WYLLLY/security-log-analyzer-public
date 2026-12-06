from datetime import UTC, datetime

import pytest

from security_log_analyzer.timestamps import (
    ContextError,
    TimestampContext,
    TimestampError,
    parse_timestamp,
)


@pytest.mark.parametrize(
    ("text", "context", "expected"),
    [
        (
            "Nov  5 10:00:00",
            TimestampContext(2026, "Europe/Paris"),
            datetime(2026, 11, 5, 9, tzinfo=UTC),
        ),
        (
            "Feb 29 23:59:59",
            TimestampContext(2024, "UTC"),
            datetime(2024, 2, 29, 23, 59, 59, tzinfo=UTC),
        ),
        ("2026-11-05T10:00:00Z", TimestampContext(), datetime(2026, 11, 5, 10, tzinfo=UTC)),
        (
            "2026-11-05T10:00:00.123456+01:00",
            TimestampContext(2000, "UTC"),
            datetime(2026, 11, 5, 9, 0, 0, 123456, tzinfo=UTC),
        ),
        (
            "2026-11-05T10:00:00-03:30",
            TimestampContext(),
            datetime(2026, 11, 5, 13, 30, tzinfo=UTC),
        ),
    ],
)
def test_parse_explicit_time(text: str, context: TimestampContext, expected: datetime) -> None:
    assert parse_timestamp(text, context) == expected


@pytest.mark.parametrize(
    "context",
    [
        TimestampContext(),
        TimestampContext(2026),
        TimestampContext(None, "UTC"),
        TimestampContext(0, "UTC"),
        TimestampContext(2026, "invalid/zone"),
    ],
)
def test_legacy_requires_valid_context(context: TimestampContext) -> None:
    with pytest.raises(ContextError):
        parse_timestamp("Nov  5 10:00:00", context)


@pytest.mark.parametrize(
    "text",
    [
        "Feb 29 10:00:00",
        "Foo 05 10:00:00",
        "Nov 31 10:00:00",
        "Oct 25 02:30:00",
        "Mar 29 02:30:00",
        "2026-11-05T10:00:60Z",
        "2026-11-05T10:00:00",
        "2026-11-05T10:00:00-00:00",
        "2026-11-05T10:00:00.1234567Z",
        "2026-13-05T10:00:00Z",
    ],
)
def test_unusable_timestamps(text: str) -> None:
    with pytest.raises(TimestampError):
        parse_timestamp(text, TimestampContext(2026, "Europe/Paris"))


def test_unrecognized_timestamp_does_not_require_legacy_context() -> None:
    with pytest.raises(TimestampError):
        parse_timestamp("garbage", TimestampContext())
