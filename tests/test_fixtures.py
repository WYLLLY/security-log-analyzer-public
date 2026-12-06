from datetime import UTC, datetime
from pathlib import Path

from security_log_analyzer.models import AuthMethod, Event, EventType, Outcome
from security_log_analyzer.reader import iter_records
from security_log_analyzer.timestamps import TimestampContext

FIXTURES = Path(__file__).parent / "fixtures"


def test_benign_exact_events() -> None:
    events = [
        item
        for item in iter_records(FIXTURES / "benign.log", "benign", TimestampContext(2026, "UTC"))
        if isinstance(item, Event)
    ]
    assert events == [
        Event(
            "benign",
            2,
            datetime(2026, 11, 5, 10, 0, 1, tzinfo=UTC),
            "srv-demo",
            "198.51.100.10",
            "alice",
            Outcome.FAILURE,
            EventType.FAILURE,
            AuthMethod.PASSWORD,
            False,
            45001,
            2,
        ),
        Event(
            "benign",
            4,
            datetime(2026, 11, 5, 10, 0, 3, tzinfo=UTC),
            "srv-demo",
            "198.51.100.10",
            "alice",
            Outcome.SUCCESS,
            EventType.SUCCESS,
            AuthMethod.PUBLICKEY,
            False,
            45001,
            2,
        ),
    ]


def test_suspicious_exact_events() -> None:
    events = list(iter_records(FIXTURES / "suspicious.log", "suspect"))
    assert events == [
        Event(
            "suspect",
            1,
            datetime(2026, 11, 5, 11, tzinfo=UTC),
            "srv-demo",
            "198.51.100.25",
            "demo",
            Outcome.UNKNOWN,
            EventType.INVALID_USER,
            AuthMethod.UNKNOWN,
            True,
            45001,
            10,
        ),
        Event(
            "suspect",
            2,
            datetime(2026, 11, 5, 11, 0, 1, tzinfo=UTC),
            "srv-demo",
            "198.51.100.25",
            "demo",
            Outcome.FAILURE,
            EventType.FAILURE,
            AuthMethod.PASSWORD,
            True,
            45001,
            10,
        ),
        Event(
            "suspect",
            3,
            datetime(2026, 11, 5, 11, 1, tzinfo=UTC),
            "srv-demo",
            "198.51.100.25",
            "alice",
            Outcome.FAILURE,
            EventType.FAILURE,
            AuthMethod.PASSWORD,
            False,
            45002,
            11,
        ),
        Event(
            "suspect",
            4,
            datetime(2026, 11, 5, 11, 2, tzinfo=UTC),
            "srv-demo",
            "198.51.100.25",
            "alice",
            Outcome.FAILURE,
            EventType.FAILURE,
            AuthMethod.PASSWORD,
            False,
            45003,
            12,
        ),
        Event(
            "suspect",
            5,
            datetime(2026, 11, 5, 11, 3, tzinfo=UTC),
            "srv-demo",
            "198.51.100.25",
            "alice",
            Outcome.FAILURE,
            EventType.FAILURE,
            AuthMethod.PASSWORD,
            False,
            45004,
            13,
        ),
        Event(
            "suspect",
            6,
            datetime(2026, 11, 5, 11, 4, tzinfo=UTC),
            "srv-demo",
            "198.51.100.25",
            "alice",
            Outcome.FAILURE,
            EventType.FAILURE,
            AuthMethod.PASSWORD,
            False,
            45005,
            14,
        ),
        Event(
            "suspect",
            7,
            datetime(2026, 11, 5, 11, 5, tzinfo=UTC),
            "srv-demo",
            "198.51.100.25",
            "alice",
            Outcome.SUCCESS,
            EventType.SUCCESS,
            AuthMethod.PUBLICKEY,
            False,
            45006,
            15,
        ),
    ]
