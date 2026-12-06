"""Streaming detection over normalized Events."""

from collections import Counter, OrderedDict
from collections.abc import Iterable, Iterator, Sequence
from datetime import UTC, datetime, timedelta
from itertools import islice

from security_log_analyzer.config import DEFAULT_RULE_CONFIG, RuleConfig
from security_log_analyzer.merge import validate_time
from security_log_analyzer.models import AuthMethod, Event, Outcome
from security_log_analyzer.rules import EVIDENCE_LIMIT, Alert, Severity
from security_log_analyzer.windows import CorrelationKey, FailureWindow, account_key, source_key


class StateLimitError(RuntimeError):
    """Continuing would require dropping relevant state."""


def detect(events: Iterable[Event], config: RuleConfig = DEFAULT_RULE_CONFIG) -> Iterator[Alert]:
    repetition = FailureWindow(source_key)
    accounts = FailureWindow(source_key)
    successes = FailureWindow(account_key)
    horizon = max(config.failures_window, config.accounts_window, config.success_window)
    active: Counter[int] = Counter()

    def release(indices: Iterable[int]) -> None:
        for index in indices:
            active[index] -= 1
            if active[index] == 0:
                del active[index]

    keys: OrderedDict[CorrelationKey, datetime] = OrderedDict()
    last_success: OrderedDict[CorrelationKey, datetime] = OrderedDict()
    previous: datetime | None = None
    for index, event in enumerate(events):
        validate_time(event, previous)
        previous = event.timestamp
        cutoff = _cutoff(event.timestamp, horizon)
        for mapping in (keys, last_success):
            while mapping and next(iter(mapping.values())) < cutoff:
                mapping.popitem(last=False)
        release(repetition.expire(_cutoff(event.timestamp, config.failures_window)))
        release(accounts.expire(_cutoff(event.timestamp, config.accounts_window)))
        release(successes.expire(_cutoff(event.timestamp, config.success_window)))
        eligible = event.outcome == Outcome.FAILURE and (
            event.method in (AuthMethod.PASSWORD, AuthMethod.KEYBOARD_INTERACTIVE)
            or (config.include_publickey_failures and event.method == AuthMethod.PUBLICKEY)
        )
        if not eligible and event.outcome != Outcome.SUCCESS:
            continue
        pair = account_key(event)
        keys[pair] = event.timestamp
        keys.move_to_end(pair)
        if len(keys) > config.max_active_events:
            raise StateLimitError("Active correlation key limit exceeded")
        if eligible:
            if len(active) >= config.max_active_events:
                raise StateLimitError("Active failure event limit exceeded")
            active[index] = 2
            group = repetition.add(index, event)
            if len(group.events) == config.failures_threshold:
                yield _alert(
                    "SSH-001",
                    event,
                    tuple(islice(group.events.values(), EVIDENCE_LIMIT)),
                    len(group.events),
                    len(group.users),
                    config.failures_threshold,
                    config.failures_window,
                    next(iter(group.events.values())).timestamp,
                )
            group = accounts.add(index, event)
            if group.users[event.username] == 1 and len(group.users) == config.accounts_threshold:
                chosen: dict[str, Event] = {}
                for failure in group.events.values():
                    chosen.setdefault(failure.username, failure)
                    if len(chosen) == EVIDENCE_LIMIT:
                        break
                yield _alert(
                    "SSH-002",
                    event,
                    tuple(chosen.values()),
                    len(group.events),
                    len(group.users),
                    config.accounts_threshold,
                    config.accounts_window,
                    next(iter(group.events.values())).timestamp,
                )
            if pair not in last_success or event.timestamp > last_success[pair]:
                successes.add(index, event)
                active[index] += 1
        else:
            success_group = successes.groups.get(pair)
            failures = (
                []
                if success_group is None
                else [f for f in success_group.events.values() if f.timestamp < event.timestamp]
            )
            if len(failures) >= config.success_failures_threshold:
                evidence = (*failures[: EVIDENCE_LIMIT - 1], event)
                yield _alert(
                    "SSH-003",
                    event,
                    evidence,
                    len(failures),
                    1,
                    config.success_failures_threshold,
                    config.success_window,
                    failures[0].timestamp,
                )
            release(successes.clear(pair))
            last_success[pair] = event.timestamp
            last_success.move_to_end(pair)


def _cutoff(now: datetime, seconds: int) -> datetime:
    try:
        return now - timedelta(seconds=seconds)
    except OverflowError:
        # A window extending before datetime's domain includes every representable event.
        return datetime.min.replace(tzinfo=UTC)


def _alert(
    rule_id: str,
    trigger: Event,
    evidence: Sequence[Event],
    failures: int,
    users: int,
    threshold: int,
    window: int,
    first_at: datetime,
) -> Alert:
    metric = users if rule_id == "SSH-002" else failures
    explanation = (
        f"{rule_id}: observed {metric}, threshold {threshold}, window {window} seconds; "
        + (
            "success after failures; correlation is not proof of compromise"
            if rule_id == "SSH-003"
            else "suspicious authentication pattern"
        )
    )
    return Alert(
        rule_id,
        Severity.MEDIUM if rule_id == "SSH-001" else Severity.HIGH,
        trigger.event_id,
        trigger.host,
        trigger.source_ip,
        trigger.username if rule_id == "SSH-003" else None,
        trigger.timestamp,
        first_at,
        trigger.timestamp,
        window,
        threshold,
        failures,
        users,
        tuple(evidence),
        failures + (1 if rule_id == "SSH-003" else 0),
        explanation,
    )
