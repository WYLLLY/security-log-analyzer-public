from collections.abc import Iterator
from dataclasses import replace

import pytest
from test_detection import event

from security_log_analyzer.config import RuleConfig
from security_log_analyzer.engine import detect
from security_log_analyzer.merge import OrderingError, merge_events
from security_log_analyzer.models import Event


def test_sorted_merge_and_stable_ties() -> None:
    a = [event(0, source="a"), event(2, source="a")]
    b = [event(0, source="b"), event(1, source="b")]
    assert list(merge_events([a, [], b])) == [a[0], b[0], b[1], a[1]]


def test_cross_file_detection() -> None:
    a = [event(i, source="a") for i in range(0, 10, 2)]
    b = [event(i, source="b") for i in range(1, 10, 2)]
    merged = list(merge_events([a, b]))
    assert [a.rule_id for a in detect(merged)] == ["SSH-001"]
    assert list(detect(merged)) == list(detect(merge_events([a, b])))


@pytest.mark.parametrize(
    "sources",
    [
        [[event(2), event(1)]],
        [[event(0), replace(event(1), timestamp=event(1).timestamp.replace(tzinfo=None))]],
        [[event(0)], [event(1)]],
        [[event(0), event(1, source="b")]],
        [[event(0), event(1, line=1)]],
    ],
)
def test_bad_source_contract(sources: list[list[object]]) -> None:
    # Parametrized cases contain Events; annotation below is narrowed explicitly.
    from typing import cast

    from security_log_analyzer.models import Event

    with pytest.raises(OrderingError):
        list(merge_events(cast(list[list[Event]], sources)))


def test_merge_is_bounded_and_limits_sources() -> None:
    seen: list[int] = []

    def sources() -> Iterator[list[Event]]:
        for i in range(33):
            seen.append(i)
            yield []

    with pytest.raises(ValueError):
        list(merge_events(sources()))
    assert len(seen) == 33


def test_merge_consumes_only_one_lookahead_per_source() -> None:
    seen = [0, 0]

    def source(index: int) -> Iterator[Event]:
        for i in range(index, 10000, 2):
            seen[index] += 1
            yield event(i, source=str(index))

    merged = merge_events([source(0), source(1)])
    assert next(merged).timestamp == event(0).timestamp
    assert seen == [1, 1]


@pytest.mark.parametrize(
    "field,value",
    [
        ("failures_threshold", 1),
        ("accounts_threshold", 0),
        ("success_failures_threshold", -1),
        ("failures_window", 0),
        ("accounts_window", -1),
        ("success_window", 0),
        ("max_active_events", 5),
        ("max_active_events", "bad"),
        ("failures_threshold", True),
        ("success_window", 1.5),
        ("include_publickey_failures", 1),
    ],
)
def test_config_rejects_invalid(field: str, value: object) -> None:
    from typing import Any

    values: dict[str, Any] = {field: value}
    with pytest.raises(ValueError):
        RuleConfig(**values)
