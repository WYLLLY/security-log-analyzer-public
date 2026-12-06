from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from security_log_analyzer.config import DEFAULT_RULE_CONFIG, RuleConfig
from security_log_analyzer.engine import StateLimitError, detect
from security_log_analyzer.merge import OrderingError
from security_log_analyzer.models import AuthMethod, Event, EventType, Outcome
from security_log_analyzer.reader import iter_records
from security_log_analyzer.rules import Alert, Severity
from security_log_analyzer.timestamps import TimestampContext

BASE = datetime(2026, 11, 5, 10, tzinfo=UTC)


def event(
    second: int,
    *,
    user: str = "alice",
    ip: str = "198.51.100.1",
    host: str = "srv",
    success: bool = False,
    method: AuthMethod = AuthMethod.PASSWORD,
    source: str = "a",
    line: int | None = None,
) -> Event:
    return Event(
        source,
        second + 1 if line is None else line,
        BASE + timedelta(seconds=second),
        host,
        ip,
        user,
        Outcome.SUCCESS if success else Outcome.FAILURE,
        EventType.SUCCESS if success else EventType.FAILURE,
        method,
        False,
        22,
        1,
    )


def alerts_for(
    events: list[Event], rule_id: str, config: RuleConfig = DEFAULT_RULE_CONFIG
) -> list[Alert]:
    return [alert for alert in detect(events, config) if alert.rule_id == rule_id]


@pytest.mark.parametrize("count", [9, 10, 11])
def test_repetition_threshold_and_explanation(count: int) -> None:
    alerts = alerts_for([event(i) for i in range(count)], "SSH-001")
    assert len(alerts) == (0 if count < 10 else 1)
    if alerts:
        alert = alerts[0]
        assert alert.severity == Severity.MEDIUM
        assert alert.failure_count == 10 and alert.threshold == 10
        assert alert.window_seconds == 300 and len(alert.evidence) == 10
        assert alert.first_event_at == BASE and alert.detected_at == BASE + timedelta(seconds=9)
        assert alert.alert_id == "SSH-001:a:10" and not alert.evidence_truncated
        assert "10" in alert.explanation and "300" in alert.explanation


def test_closed_boundary_and_rearming() -> None:
    config = RuleConfig(failures_threshold=2, failures_window=10)
    assert len(alerts_for([event(0), event(10)], "SSH-001", config)) == 1
    assert not alerts_for([event(0), event(11)], "SSH-001", config)
    assert (
        len(alerts_for([event(0), event(1), event(2), event(20), event(21)], "SSH-001", config))
        == 2
    )


def test_distinct_accounts_and_no_repeated_alert() -> None:
    assert not alerts_for([event(i) for i in range(20)], "SSH-002")
    events = [event(i, user=f"u{i}") for i in range(6)]
    alerts = alerts_for(events, "SSH-002")
    assert len(alerts) == 1
    assert alerts[0].distinct_user_count == 5 and alerts[0].severity == Severity.HIGH
    assert len({e.username for e in alerts[0].evidence}) == 5


def test_accounts_boundary_and_rearming() -> None:
    cfg = RuleConfig(accounts_threshold=2, accounts_window=10)
    assert len(alerts_for([event(0), event(10, user="bob")], "SSH-002", cfg)) == 1
    assert not alerts_for([event(0), event(11, user="bob")], "SSH-002", cfg)
    events = [event(0), event(1, user="bob"), event(20), event(21, user="bob")]
    assert len(alerts_for(events, "SSH-002", cfg)) == 2


def test_success_after_failures_and_reset() -> None:
    events = [event(i) for i in range(5)] + [
        event(5, success=True, method=AuthMethod.PUBLICKEY),
        event(6, success=True),
    ]
    alerts = alerts_for(events, "SSH-003")
    assert len(alerts) == 1
    assert alerts[0].failure_count == 5 and alerts[0].severity == Severity.HIGH
    assert alerts[0].evidence[-1] == events[5] and alerts[0].evidence_total == 6
    assert alerts[0].username == "alice" and alerts[0].window_seconds == 900


@pytest.mark.parametrize(
    "variant",
    [
        "four",
        "other_user",
        "other_ip",
        "other_host",
        "outside",
        "intermediate",
        "same_instant",
        "success_first",
    ],
)
def test_success_negative_scenarios(variant: str) -> None:
    failures = [event(i) for i in range(5)]
    success = event(5, success=True)
    if variant == "four":
        failures = failures[:4]
    if variant == "other_user":
        success = replace(success, username="bob")
    if variant == "other_ip":
        success = replace(success, source_ip="198.51.100.2")
    if variant == "other_host":
        success = replace(success, host="other")
    if variant == "outside":
        success = event(905, success=True)
    if variant == "intermediate":
        failures.insert(3, event(2, success=True, line=99))
    if variant == "same_instant":
        failures = [event(5, line=i + 1) for i in range(5)]
    events = failures + [success]
    if variant == "success_first":
        events = [event(0, success=True)] + [event(i + 1) for i in range(5)]
    assert not alerts_for(events, "SSH-003")


def test_success_lower_boundary_and_equal_time_determinism() -> None:
    cfg = RuleConfig(success_failures_threshold=2, success_window=10)
    assert len(alerts_for([event(0), event(1), event(10, success=True)], "SSH-003", cfg)) == 1
    assert not alerts_for([event(0), event(1), event(11, success=True)], "SSH-003", cfg)
    for events in (
        [event(0), event(0, success=True), event(1), event(2, success=True)],
        [event(0, success=True), event(0), event(1), event(2, success=True)],
    ):
        assert not alerts_for(events, "SSH-003", cfg)


@pytest.mark.parametrize("change", ["ip", "host"])
def test_isolation(change: str) -> None:
    events = [event(i) for i in range(9)]
    events += [event(10, ip="198.51.100.2") if change == "ip" else event(10, host="other")]
    assert not alerts_for(events, "SSH-001")


def test_methods_and_context() -> None:
    events = [event(i, method=AuthMethod.PUBLICKEY) for i in range(10)]
    assert not list(detect(events))
    assert len(alerts_for(events, "SSH-001", RuleConfig(include_publickey_failures=True))) == 1
    pam = [event(i, method=AuthMethod.KEYBOARD_INTERACTIVE) for i in range(10)]
    assert len(alerts_for(pam, "SSH-001")) == 1
    contexts = [
        replace(event(i), outcome=Outcome.UNKNOWN, event_type=EventType.INVALID_USER)
        for i in range(20)
    ]
    assert not list(detect(contexts))


def test_overlapping_rules_and_evidence_limit() -> None:
    events = [event(i, user=f"u{i % 5}") for i in range(10)]
    assert {a.rule_id for a in detect(events)} == {"SSH-001", "SSH-002"}
    many = [event(i) for i in range(30)] + [event(31, success=True)]
    cfg = RuleConfig(failures_threshold=30, success_failures_threshold=25)
    alerts = list(detect(many, cfg))
    assert {a.rule_id for a in alerts} == {"SSH-001", "SSH-003"}
    for alert in alerts:
        assert len(alert.evidence) == 20 and alert.evidence_truncated
        assert alert.failure_count == 30
    assert alerts[-1].evidence[-1].outcome == Outcome.SUCCESS


def test_limits_and_expiry() -> None:
    cfg = RuleConfig(
        failures_threshold=2,
        accounts_threshold=2,
        success_failures_threshold=2,
        max_active_events=2,
    )
    with pytest.raises(StateLimitError):
        list(detect([event(0), event(1), event(2)], cfg))
    with pytest.raises(StateLimitError):
        list(detect([event(i, user=f"u{i}", success=True) for i in range(3)], cfg))
    spaced = [event(i * 1000, user=f"u{i}", success=i % 2 == 0) for i in range(1000)]
    assert not list(detect(spaced, cfg))


def test_reproducibility_and_laziness() -> None:
    calls: list[int] = []

    def source() -> Iterator[Event]:
        for i in range(10000):
            calls.append(i)
            yield event(i)

    stream = detect(source())
    first = next(stream)
    assert first.rule_id == "SSH-001" and len(calls) == 10
    events = [event(i) for i in range(10)]
    assert list(detect(events)) == list(detect(iter(events)))


def test_unsorted_or_naive_engine_input_rejected() -> None:
    with pytest.raises(OrderingError):
        list(detect([event(2), event(1)]))
    with pytest.raises(OrderingError):
        list(detect([replace(event(0), timestamp=BASE.replace(tzinfo=None))]))


def test_benign_reference_fixture_has_no_alerts() -> None:
    records = iter_records(
        Path(__file__).parent / "fixtures/benign.log", "benign", TimestampContext(2026, "UTC")
    )
    assert not list(detect(r for r in records if isinstance(r, Event)))


def test_minimum_timestamp_and_unbounded_window() -> None:
    early = [
        replace(event(i), timestamp=datetime.min.replace(tzinfo=UTC) + timedelta(seconds=i))
        for i in range(10)
    ]
    assert len(alerts_for(early, "SSH-001")) == 1
    huge = RuleConfig(failures_window=10**30)
    assert len(alerts_for([event(i) for i in range(10)], "SSH-001", huge)) == 1


def test_known_positive_corpus_exact_alerts() -> None:
    records = iter_records(Path(__file__).parent / "fixtures/detection-positive.log", "positive")
    alerts = list(detect(record for record in records if isinstance(record, Event)))
    actual = {(a.rule_id, a.trigger_event_id) for a in alerts}
    expected = {("SSH-002", "positive:5"), ("SSH-001", "positive:10"), ("SSH-003", "positive:11")}
    assert actual - expected == set(), "False positives on known positive fixture"
    assert expected - actual == set(), "False negatives on known positive fixture"
    assert [(a.failure_count, a.distinct_user_count) for a in alerts] == [(5, 5), (10, 6), (5, 1)]


def test_many_successes_same_key_are_bounded() -> None:
    cfg = RuleConfig(
        failures_threshold=2,
        accounts_threshold=2,
        success_failures_threshold=2,
        max_active_events=2,
    )
    assert not list(detect((event(0, success=True, line=i + 1) for i in range(10000)), cfg))


def test_expiry_after_success_retains_new_generation() -> None:
    cfg = RuleConfig(success_failures_threshold=2, success_window=10)
    events = [
        event(0),
        event(1),
        event(2, success=True),
        event(9),
        event(10),
        event(11, success=True),
    ]
    alerts = alerts_for(events, "SSH-003", cfg)
    assert len(alerts) == 2
    assert [e.timestamp for e in alerts[-1].evidence] == [
        BASE + timedelta(seconds=i) for i in (9, 10, 11)
    ]


def test_closed_failures_release_capacity_after_the_source_windows_expire() -> None:
    cfg = RuleConfig(
        failures_threshold=2,
        failures_window=1,
        accounts_threshold=2,
        accounts_window=1,
        success_failures_threshold=2,
        success_window=60,
        max_active_events=2,
    )
    events = [
        event(0),
        event(1, success=True),
        event(3),
        event(4, success=True),
        event(6),
        event(7, success=True),
        event(9),
        event(10),
        event(11, success=True),
    ]
    alerts = list(detect(events, cfg))
    assert [a.rule_id for a in alerts] == ["SSH-001", "SSH-003"]
    assert [e.timestamp for e in alerts[-1].evidence] == [
        BASE + timedelta(seconds=i) for i in (9, 10, 11)
    ]


def test_closing_success_window_does_not_release_live_source_failures() -> None:
    cfg = RuleConfig(
        failures_threshold=2,
        failures_window=60,
        accounts_threshold=2,
        accounts_window=1,
        success_failures_threshold=2,
        success_window=10,
        max_active_events=2,
    )
    with pytest.raises(StateLimitError, match="Active failure event limit"):
        list(detect([event(0), event(1, success=True), event(2), event(3)], cfg))
