"""Normalize individual OpenSSH messages without I/O."""

import re
from ipaddress import ip_address

from security_log_analyzer.models import (
    AuthMethod,
    Diagnostic,
    Event,
    EventType,
    Ignored,
    Outcome,
    ParseResult,
)
from security_log_analyzer.timestamps import (
    DEFAULT_CONTEXT,
    TimestampContext,
    TimestampError,
    parse_timestamp,
)

TAGS = {"sshd", "sshd-session", "sshd-auth"}
ENVELOPE = re.compile(
    r"(?P<stamp>[A-Z][a-z]{2} +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2}|\S+) "
    r"(?P<host>\S+) (?P<tag>[A-Za-z0-9_-]+)(?:\[(?P<pid>[0-9]+)\])?: (?P<message>.*)"
)
AUTH = re.compile(
    r"(?P<result>Failed|Accepted) (?P<method>password|publickey|keyboard-interactive(?:/pam)?) "
    r"for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>\S+) "
    r"port (?P<port>[0-9]+) ssh2(?: \[preauth\]|: [^\r\n]*)?"
)
INVALID = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>\S+) port (?P<port>[0-9]+)(?: \[preauth\])?"
)
KNOWN_CONTEXT = re.compile(
    r"(?:pam_unix\(sshd:(?:auth|session)\):|Connection closed |Connection reset |"
    r"Disconnected from |Received disconnect from |Partial |Postponed )"
)


def parse_line(
    text: str,
    source_id: str,
    line_number: int,
    context: TimestampContext = DEFAULT_CONTEXT,
) -> ParseResult:
    text = text.rstrip("\r\n")
    envelope = ENVELOPE.fullmatch(text)
    if envelope is None:
        if re.search(r"\bsshd(?:-session|-auth)?(?:\[|:)", text):
            return Diagnostic(source_id, line_number, "malformed_ssh", "Invalid SSH envelope")
        return Ignored(source_id, line_number, "non_ssh")
    if envelope["tag"] not in TAGS:
        return Ignored(source_id, line_number, "non_ssh")
    try:
        timestamp = parse_timestamp(envelope["stamp"], context)
    except TimestampError as exc:
        return Diagnostic(source_id, line_number, "invalid_timestamp", str(exc))
    if envelope["pid"] is None or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,255}", envelope["host"]):
        return Diagnostic(source_id, line_number, "malformed_ssh", "Invalid SSH host or PID")
    message = envelope["message"]
    if KNOWN_CONTEXT.match(message):
        return Ignored(source_id, line_number, "known_context")
    match = AUTH.fullmatch(message)
    invalid_match = INVALID.fullmatch(message)
    if match is None and invalid_match is None:
        return Diagnostic(source_id, line_number, "unsupported_ssh", "Unrecognized SSH message")
    selected = match if match is not None else invalid_match
    assert selected is not None
    try:
        address = ip_address(selected["ip"])
        port = int(selected["port"])
        pid = int(envelope["pid"])
        if "%" in selected["ip"] or not 1 <= port <= 65535:
            raise ValueError
        if len(selected["user"]) > 100 or not selected["user"].isprintable():
            raise ValueError
    except ValueError:
        return Diagnostic(
            source_id, line_number, "invalid_fields", "Invalid SSH address, user or port"
        )
    outcome = (
        Outcome.UNKNOWN
        if match is None
        else (Outcome.FAILURE if match["result"] == "Failed" else Outcome.SUCCESS)
    )
    event_type = {
        Outcome.UNKNOWN: EventType.INVALID_USER,
        Outcome.FAILURE: EventType.FAILURE,
        Outcome.SUCCESS: EventType.SUCCESS,
    }[outcome]
    method = AuthMethod.UNKNOWN if match is None else AuthMethod(match["method"].split("/")[0])
    invalid_user = match is None or bool(match["invalid"])
    if outcome == Outcome.SUCCESS and invalid_user:
        return Diagnostic(
            source_id, line_number, "invalid_fields", "Accepted invalid user is inconsistent"
        )
    return Event(
        source_id,
        line_number,
        timestamp,
        envelope["host"].lower(),
        str(address),
        selected["user"],
        outcome,
        event_type,
        method,
        invalid_user,
        port,
        pid,
    )
