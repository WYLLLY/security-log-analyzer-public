"""Immutable normalized records, independent of I/O and presentation."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum


class Outcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class EventType(StrEnum):
    SUCCESS = "authentication_success"
    FAILURE = "authentication_failure"
    INVALID_USER = "invalid_user"


class AuthMethod(StrEnum):
    PASSWORD = "password"
    PUBLICKEY = "publickey"
    KEYBOARD_INTERACTIVE = "keyboard-interactive"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class Event:
    source_id: str
    line_number: int
    timestamp: datetime
    host: str
    source_ip: str
    username: str
    outcome: Outcome
    event_type: EventType
    method: AuthMethod
    invalid_user: bool
    port: int
    pid: int

    @property
    def event_id(self) -> str:
        return f"{self.source_id}:{self.line_number}"


@dataclass(frozen=True, slots=True)
class Diagnostic:
    source_id: str
    line_number: int
    code: str
    message: str


@dataclass(frozen=True, slots=True)
class Ignored:
    source_id: str
    line_number: int
    reason: str


type ParseResult = Event | Diagnostic | Ignored
