"""Detection rules over parsed SSH authentication events.

Two rules, both deliberately simple and explainable:

1. **Brute force** -- at least ``threshold`` failed logins for the same
   ``(source_ip, username)`` pair inside any sliding window of
   ``window_seconds``. Overlapping triggering windows are merged, so a
   sustained burst is reported as one incident whose count is every
   failure that took part in a dense window, not just the first few.

2. **Rapid IP switching** -- successful logins for the same username
   from *different* source IPs where consecutive successes are at most
   ``window_seconds`` apart. Consecutive flagged successes are merged
   into one incident (e.g. A -> B -> A in quick succession is one
   incident with two IPs, not two incidents).

Both rules are heuristics. An IP address is not an identity: NAT, VPN
exit nodes, DHCP churn, and a user legitimately moving between networks
can all look like rapid switching, and a slow or distributed guessing
attack can stay under any fixed threshold. See the README limitations.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from .parser import AuthEvent


@dataclass(frozen=True)
class Incident:
    """A group of related events flagged by one detection rule."""

    kind: str  # "brute_force" or "rapid_ip_switch"
    severity: str  # "medium" or "high" (heuristic, see below)
    username: str
    source_ips: tuple[str, ...]
    events: tuple[AuthEvent, ...]

    @property
    def count(self) -> int:
        return len(self.events)

    @property
    def first_seen(self):
        return self.events[0].timestamp

    @property
    def last_seen(self):
        return self.events[-1].timestamp

    def to_dict(self) -> dict:
        return {
            "type": self.kind,
            "severity": self.severity,
            "username": self.username,
            "source_ips": list(self.source_ips),
            "event_count": self.count,
            "first_seen": self.first_seen.isoformat(sep=" "),
            "last_seen": self.last_seen.isoformat(sep=" "),
            "evidence_line_numbers": [e.line_number for e in self.events],
            "events": [e.to_dict() for e in self.events],
        }


def _merged_groups(
    flagged: list[bool],
    events: list[AuthEvent],
    max_gap_seconds: int,
) -> list[tuple[int, int]]:
    """Return ``(start, end)`` inclusive ranges of flagged events.

    A run of flagged events is split not only by an unflagged event but
    also by a time gap larger than the detection window: two bursts an
    hour apart are two incidents even when no unflagged event sits
    between them in the list.
    """
    groups: list[tuple[int, int]] = []
    start: int | None = None
    for i, is_flagged in enumerate(flagged):
        if not is_flagged:
            if start is not None:
                groups.append((start, i - 1))
                start = None
            continue
        if start is None:
            start = i
        else:
            gap = (events[i].timestamp - events[i - 1].timestamp).total_seconds()
            if gap > max_gap_seconds:
                groups.append((start, i - 1))
                start = i
    if start is not None:
        groups.append((start, len(flagged) - 1))
    return groups


def detect_brute_force(
    events: list[AuthEvent],
    threshold: int = 5,
    window_seconds: int = 300,
) -> list[Incident]:
    """Flag dense bursts of failed logins per (source_ip, username).

    A window is inclusive: failures exactly ``window_seconds`` apart
    still count as inside the same window. Severity is "high" when an
    incident contains at least twice the threshold, otherwise "medium".
    """
    if threshold < 2:
        raise ValueError("brute-force threshold must be at least 2")
    if window_seconds <= 0:
        raise ValueError("brute-force window must be positive")

    failures_by_pair: dict[tuple[str, str], list[AuthEvent]] = defaultdict(list)
    for event in events:
        if event.result == "failed":
            failures_by_pair[(event.source_ip, event.username)].append(event)

    incidents: list[Incident] = []
    for (source_ip, username), failures in failures_by_pair.items():
        failures.sort(key=lambda e: e.timestamp)
        n = len(failures)
        # Difference array so marking a whole triggering window is O(1);
        # the scan itself is a two-pointer sliding window, O(n) overall.
        diff = [0] * (n + 1)
        left = 0
        for right in range(n):
            while (
                failures[right].timestamp - failures[left].timestamp
            ).total_seconds() > window_seconds:
                left += 1
            if right - left + 1 >= threshold:
                diff[left] += 1
                diff[right + 1] -= 1

        flagged: list[bool] = []
        running = 0
        for i in range(n):
            running += diff[i]
            flagged.append(running > 0)

        for start, end in _merged_groups(flagged, failures, window_seconds):
            burst = tuple(failures[start : end + 1])
            incidents.append(
                Incident(
                    kind="brute_force",
                    severity="high" if len(burst) >= 2 * threshold else "medium",
                    username=username,
                    source_ips=(source_ip,),
                    events=burst,
                )
            )

    incidents.sort(key=lambda i: i.first_seen)
    return incidents


def detect_rapid_ip_switching(
    events: list[AuthEvent],
    window_seconds: int = 600,
) -> list[Incident]:
    """Flag same-user successes from different IPs close together in time.

    Only *consecutive* successes for a user are compared. A success from
    the same IP as the previous one never flags, and a switch slower
    than ``window_seconds`` never flags. Severity is "high" when three
    or more distinct IPs appear in one incident, otherwise "medium".
    """
    if window_seconds <= 0:
        raise ValueError("IP-switch window must be positive")

    successes_by_user: dict[str, list[AuthEvent]] = defaultdict(list)
    for event in events:
        if event.result == "success":
            successes_by_user[event.username].append(event)

    incidents: list[Incident] = []
    for username, successes in successes_by_user.items():
        successes.sort(key=lambda e: e.timestamp)
        flagged = [False] * len(successes)
        for i in range(1, len(successes)):
            previous, current = successes[i - 1], successes[i]
            gap = (current.timestamp - previous.timestamp).total_seconds()
            if current.source_ip != previous.source_ip and gap <= window_seconds:
                flagged[i - 1] = True
                flagged[i] = True

        for start, end in _merged_groups(flagged, successes, window_seconds):
            group = tuple(successes[start : end + 1])
            source_ips = tuple(sorted({e.source_ip for e in group}))
            incidents.append(
                Incident(
                    kind="rapid_ip_switch",
                    severity="high" if len(source_ips) >= 3 else "medium",
                    username=username,
                    source_ips=source_ips,
                    events=group,
                )
            )

    incidents.sort(key=lambda i: i.first_seen)
    return incidents
