"""Expiring failure windows shared by detection predicates."""

from collections import Counter, OrderedDict
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime

from security_log_analyzer.models import Event

type CorrelationKey = tuple[str, ...]


def source_key(event: Event) -> CorrelationKey:
    return (event.host, event.source_ip)


def account_key(event: Event) -> CorrelationKey:
    return (event.host, event.source_ip, event.username)


@dataclass(slots=True)
class Group:
    events: OrderedDict[int, Event] = field(default_factory=OrderedDict)
    users: Counter[str] = field(default_factory=Counter)


class FailureWindow:
    def __init__(self, key: Callable[[Event], CorrelationKey]) -> None:
        self.key = key
        self.events: OrderedDict[int, Event] = OrderedDict()
        self.groups: dict[CorrelationKey, Group] = {}

    def expire(self, before: datetime) -> Iterator[int]:
        while self.events:
            index, event = next(iter(self.events.items()))
            if event.timestamp >= before:
                break
            del self.events[index]
            key = self.key(event)
            group = self.groups[key]
            del group.events[index]
            group.users[event.username] -= 1
            if group.users[event.username] == 0:
                del group.users[event.username]
            if not group.events:
                del self.groups[key]
            yield index

    def add(self, index: int, event: Event) -> Group:
        key = self.key(event)
        group = self.groups.get(key)
        if group is None:
            group = Group()
            self.groups[key] = group
        group.events[index] = event
        group.users[event.username] += 1
        self.events[index] = event
        return group

    def clear(self, key: CorrelationKey) -> Iterator[int]:
        group = self.groups.pop(key, None)
        if group is not None:
            for index in group.events:
                del self.events[index]
                yield index
