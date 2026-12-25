"""Parsing for Linux ``auth.log`` style SSH authentication lines.

Only two kinds of sshd lines are recognised, on purpose:

* ``Failed password for [invalid user] <user> from <ip> port <n> ssh2``
* ``Accepted password|publickey for <user> from <ip> port <n> ssh2``

Two timestamp shapes are supported at the start of a line:

* classic syslog: ``Dec 24 09:00:12 hostname sshd[1234]: ...``
  (no year in the log, so the caller supplies one)
* ISO-like: ``2026-12-24T09:00:12 hostname sshd[1234]: ...`` or
  ``2026-12-24 09:00:12 hostname sshd[1234]: ...``

Anything else (cron noise, session open/close lines, comments) is
ignored by the parser and counted as an ignored line by the caller.
Timestamps are treated as naive local times exactly as written in the
log; no timezone conversion is attempted.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

# Dec 24 09:00:12  /  Dec  4 09:00:12
_SYSLOG_TS = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})\s+"
)
# 2026-12-24T09:00:12  /  2026-12-24 09:00:12  (optional fractional seconds)
_ISO_TS = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2})[T ]"
    r"(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})(?:\.\d+)?\s+"
)

_SSHD_EVENT = re.compile(
    r"sshd\[\d+\]:\s+"
    r"(?P<result>Failed|Accepted)\s+"
    r"(?P<method>password|publickey)\s+for\s+"
    r"(?P<invalid>invalid user\s+)?"
    r"(?P<user>\S+)\s+from\s+"
    r"(?P<ip>\S+)\s+port\s+\d+"
)


@dataclass(frozen=True)
class AuthEvent:
    """One parsed SSH authentication attempt."""

    timestamp: datetime
    username: str
    source_ip: str
    result: str  # "failed" or "success"
    auth_method: str  # "password" or "publickey"
    invalid_user: bool
    line_number: int  # 1-based line number in the source file

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp.isoformat(sep=" "),
            "username": self.username,
            "source_ip": self.source_ip,
            "result": self.result,
            "auth_method": self.auth_method,
            "invalid_user": self.invalid_user,
            "line_number": self.line_number,
        }


def _parse_timestamp(line: str, year: int) -> datetime | None:
    match = _ISO_TS.match(line)
    if match:
        year_s, month_s, day_s = match.group("date").split("-")
        try:
            return datetime(
                int(year_s), int(month_s), int(day_s),
                int(match.group("h")), int(match.group("m")),
                int(match.group("s")),
            )
        except ValueError:
            return None

    match = _SYSLOG_TS.match(line)
    if match and match.group("mon") in _MONTHS:
        try:
            return datetime(
                year, _MONTHS[match.group("mon")], int(match.group("day")),
                int(match.group("h")), int(match.group("m")),
                int(match.group("s")),
            )
        except ValueError:
            return None

    return None


def parse_line(line: str, line_number: int, year: int) -> AuthEvent | None:
    """Parse one log line, returning ``None`` if it is not an SSH auth event."""
    event_match = _SSHD_EVENT.search(line)
    if event_match is None:
        return None
    timestamp = _parse_timestamp(line, year)
    if timestamp is None:
        return None
    return AuthEvent(
        timestamp=timestamp,
        username=event_match.group("user"),
        source_ip=event_match.group("ip"),
        result="failed" if event_match.group("result") == "Failed" else "success",
        auth_method=event_match.group("method"),
        invalid_user=event_match.group("invalid") is not None,
        line_number=line_number,
    )


def parse_lines(lines: list[str], year: int) -> tuple[list[AuthEvent], int]:
    """Parse log lines.

    Returns ``(events, ignored_count)`` where ``ignored_count`` is the
    number of non-empty lines that were not recognised SSH auth events.
    Events are returned sorted by timestamp (stable for equal times),
    because detection windows assume chronological order even if the
    input file is slightly out of order.
    """
    events: list[AuthEvent] = []
    ignored = 0
    for line_number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        event = parse_line(line, line_number, year)
        if event is None:
            ignored += 1
        else:
            events.append(event)
    events.sort(key=lambda e: e.timestamp)
    return events, ignored
