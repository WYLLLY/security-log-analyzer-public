"""Validated, immutable detection parameters."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class RuleConfig:
    failures_threshold: int = 10
    failures_window: int = 300
    accounts_threshold: int = 5
    accounts_window: int = 600
    success_failures_threshold: int = 5
    success_window: int = 900
    include_publickey_failures: bool = False
    max_active_events: int = 100000

    def __post_init__(self) -> None:
        if type(self.max_active_events) is not int or self.max_active_events < 1:
            raise ValueError("max_active_events must be a positive integer")
        for name in ("failures_threshold", "accounts_threshold", "success_failures_threshold"):
            value = getattr(self, name)
            if type(value) is not int or not 2 <= value <= self.max_active_events:
                raise ValueError(f"{name} must be an integer >=2 and <= max_active_events")
        for name in ("failures_window", "accounts_window", "success_window", "max_active_events"):
            value = getattr(self, name)
            if type(value) is not int or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        if type(self.include_publickey_failures) is not bool:
            raise ValueError("include_publickey_failures must be a bool")


DEFAULT_RULE_CONFIG = RuleConfig()
