"""Detection results independent of file access and presentation."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from security_log_analyzer.models import Event

RULESET_VERSION = "1.0"
EVIDENCE_LIMIT = 20


class Severity(StrEnum):
    MEDIUM = "medium"
    HIGH = "high"


@dataclass(frozen=True, slots=True)
class Alert:
    rule_id: str
    severity: Severity
    trigger_event_id: str
    host: str
    source_ip: str
    username: str | None
    detected_at: datetime
    first_event_at: datetime
    last_event_at: datetime
    window_seconds: int
    threshold: int
    failure_count: int
    distinct_user_count: int
    evidence: tuple[Event, ...]
    evidence_total: int
    explanation: str
    ruleset_version: str = RULESET_VERSION

    @property
    def alert_id(self) -> str:
        return f"{self.rule_id}:{self.trigger_event_id}"

    @property
    def evidence_truncated(self) -> bool:
        return len(self.evidence) < self.evidence_total
