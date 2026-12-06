import pytest

from security_log_analyzer.models import AuthMethod, Diagnostic, Event, EventType, Ignored, Outcome
from security_log_analyzer.parser import parse_line
from security_log_analyzer.timestamps import ContextError, TimestampContext

PREFIX = "2026-11-05T10:00:00Z Srv-Demo sshd[1201]: "


@pytest.mark.parametrize("tag", ["sshd", "sshd-session", "sshd-auth"])
@pytest.mark.parametrize(
    "method", ["password", "publickey", "keyboard-interactive", "keyboard-interactive/pam"]
)
@pytest.mark.parametrize("word", ["Failed", "Accepted"])
def test_canonical_authentication(tag: str, method: str, word: str) -> None:
    line = (
        f"2026-11-05T10:00:00Z Srv-Demo {tag}[1201]: {word} {method} "
        "for Alice from 2001:0db8:0:0::23 port 45001 ssh2: ED25519 SHA256:synthetic"
    )
    event = parse_line(line, "src-001", 42)
    assert isinstance(event, Event)
    assert event.host == "srv-demo"
    assert event.source_ip == "2001:db8::23"
    assert event.username == "Alice"
    assert event.method == AuthMethod(method.split("/")[0])
    assert event.outcome == (Outcome.FAILURE if word == "Failed" else Outcome.SUCCESS)
    assert event.event_type == (EventType.FAILURE if word == "Failed" else EventType.SUCCESS)
    assert event.event_id == "src-001:42"
    assert event.port == 45001 and event.pid == 1201


def test_invalid_user_is_context_not_second_failure() -> None:
    context = parse_line(PREFIX + "Invalid user bob from 198.51.100.23 port 45001", "a", 1)
    failure = parse_line(
        PREFIX
        + "Failed password for invalid user bob from 198.51.100.23 port 45001 ssh2 [preauth]",
        "a",
        2,
    )
    assert isinstance(context, Event) and context.event_type == EventType.INVALID_USER
    assert context.outcome == Outcome.UNKNOWN and context.invalid_user
    assert (
        isinstance(failure, Event) and failure.outcome == Outcome.FAILURE and failure.invalid_user
    )


@pytest.mark.parametrize(
    "message",
    [
        "pam_unix(sshd:auth): authentication failure; user=alice",
        "pam_unix(sshd:session): session opened for user alice",
        "Connection closed by authenticating user alice 198.51.100.23 port 45001 [preauth]",
        "Disconnected from user alice 198.51.100.23 port 45001",
        "Partial publickey for alice from 198.51.100.23 port 45001 ssh2",
        "Postponed publickey for alice from 198.51.100.23 port 45001 ssh2",
    ],
)
def test_known_context_ignored(message: str) -> None:
    assert isinstance(parse_line(PREFIX + message, "a", 1), Ignored)


@pytest.mark.parametrize(
    "message",
    [
        "Failed password for alice from evil.example port 45001 ssh2",
        "Failed password for alice from 999.1.2.3 port 45001 ssh2",
        "Failed password for alice from fe80::1%eth0 port 22 ssh2",
        "Failed password for alice from 198.51.100.23 port 0 ssh2",
        "Failed password for alice from 198.51.100.23 port 65536 ssh2",
        "Failed password for alice from 198.51.100.23 port 22 ssh2 trailing garbage",
        "Failed password for alice from",
        "Accepted gssapi-with-mic for alice from 198.51.100.23 port 22 ssh2",
        "Unknown SSH message",
    ],
)
def test_unusable_ssh_is_diagnostic(message: str) -> None:
    assert isinstance(parse_line(PREFIX + message, "a", 1), Diagnostic)


def test_non_ssh_and_empty_ignored() -> None:
    assert isinstance(parse_line("", "a", 1), Ignored)
    assert isinstance(
        parse_line(PREFIX.replace("sshd", "sudo") + "Failed password for alice", "a", 2), Ignored
    )


def test_legacy_context_and_bad_timestamp() -> None:
    line = (
        "Nov  5 10:00:00 srv sshd[1]: Accepted password for alice from 198.51.100.23 port 22 ssh2"
    )
    with pytest.raises(ContextError):
        parse_line(line, "a", 1)
    event = parse_line(line + "\r\n", "a", 1, TimestampContext(2026, "UTC"))
    assert isinstance(event, Event) and event.timestamp.year == 2026
    bad = parse_line(line.replace("Nov  5", "Nov 31"), "a", 2, TimestampContext(2026, "UTC"))
    assert isinstance(bad, Diagnostic)


@pytest.mark.parametrize(
    "line",
    [
        "garbled sshd[1]: Failed password",
        "2026-11-05T10:00:00Z srv sshd: Failed password",
        PREFIX + "Failed password for a\x00 from 198.51.100.1 port 22 ssh2",
    ],
)
def test_malformed_ssh_never_silently_ignored(line: str) -> None:
    assert isinstance(parse_line(line, "a", 1), Diagnostic)
