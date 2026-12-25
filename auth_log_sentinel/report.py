"""Incident report building and rendering (JSON-friendly dict + Markdown)."""

from __future__ import annotations

from .detector import Incident
from .parser import AuthEvent


def build_report(
    *,
    source_name: str,
    total_lines: int,
    ignored_lines: int,
    events: list[AuthEvent],
    incidents: list[Incident],
    brute_threshold: int,
    brute_window_seconds: int,
    ip_switch_window_seconds: int,
) -> dict:
    """Assemble the report as a plain dict (the JSON output shape)."""
    failed = [e for e in events if e.result == "failed"]
    succeeded = [e for e in events if e.result == "success"]
    return {
        "tool": "auth-log-sentinel",
        "source_file": source_name,
        "summary": {
            "total_lines": total_lines,
            "parsed_auth_events": len(events),
            "ignored_lines": ignored_lines,
            "failed_logins": len(failed),
            "successful_logins": len(succeeded),
            "unique_source_ips": len({e.source_ip for e in events}),
            "unique_usernames": len({e.username for e in events}),
            "incidents": len(incidents),
            "brute_force_incidents": sum(
                1 for i in incidents if i.kind == "brute_force"
            ),
            "rapid_ip_switch_incidents": sum(
                1 for i in incidents if i.kind == "rapid_ip_switch"
            ),
        },
        "detection_settings": {
            "brute_force_threshold": brute_threshold,
            "brute_force_window_seconds": brute_window_seconds,
            "rapid_ip_switch_window_seconds": ip_switch_window_seconds,
        },
        "incidents": [incident.to_dict() for incident in incidents],
    }


def _incident_title(incident: dict) -> str:
    if incident["type"] == "brute_force":
        return (
            f"Brute force: {incident['event_count']} failed logins for "
            f"`{incident['username']}` from {incident['source_ips'][0]}"
        )
    ips = ", ".join(incident["source_ips"])
    return (
        f"Rapid IP switch: `{incident['username']}` logged in successfully "
        f"from {len(incident['source_ips'])} IPs ({ips})"
    )


def render_markdown(report: dict) -> str:
    """Render a report dict as a human-readable Markdown document."""
    summary = report["summary"]
    settings = report["detection_settings"]
    lines: list[str] = [
        "# Auth Log Sentinel — Incident Report",
        "",
        f"Source file: `{report['source_file']}`",
        "",
        "## Summary",
        "",
        "| Metric | Count |",
        "| --- | ---: |",
        f"| Total lines read | {summary['total_lines']} |",
        f"| Parsed SSH auth events | {summary['parsed_auth_events']} |",
        f"| Ignored lines (not SSH auth events) | {summary['ignored_lines']} |",
        f"| Failed logins | {summary['failed_logins']} |",
        f"| Successful logins | {summary['successful_logins']} |",
        f"| Unique source IPs | {summary['unique_source_ips']} |",
        f"| Unique usernames | {summary['unique_usernames']} |",
        f"| Incidents flagged | {summary['incidents']} |",
        "",
        "## Detection settings",
        "",
        f"- Brute force: at least {settings['brute_force_threshold']} failed "
        f"logins for the same IP + username within "
        f"{settings['brute_force_window_seconds']} seconds (sliding window).",
        f"- Rapid IP switch: successful logins for the same username from "
        f"different IPs within "
        f"{settings['rapid_ip_switch_window_seconds']} seconds of each other.",
        "",
        "## Incidents",
        "",
    ]

    if not report["incidents"]:
        lines.append("No incidents flagged with the current settings.")
        lines.append("")
    else:
        for number, incident in enumerate(report["incidents"], start=1):
            lines.append(f"### {number}. {_incident_title(incident)}")
            lines.append("")
            lines.append(f"- Type: `{incident['type']}`")
            lines.append(f"- Severity: {incident['severity']}")
            lines.append(f"- Username: `{incident['username']}`")
            lines.append(
                "- Source IP(s): " + ", ".join(incident["source_ips"])
            )
            lines.append(f"- Events: {incident['event_count']}")
            lines.append(
                f"- First seen: {incident['first_seen']}  "
                f"Last seen: {incident['last_seen']}"
            )
            lines.append(
                "- Evidence line numbers: "
                + ", ".join(str(n) for n in incident["evidence_line_numbers"])
            )
            lines.append("")
            lines.append("| Time | Result | Method | User | Source IP | Line |")
            lines.append("| --- | --- | --- | --- | --- | ---: |")
            for event in incident["events"]:
                user = event["username"]
                if event["invalid_user"]:
                    user += " (invalid user)"
                lines.append(
                    f"| {event['timestamp']} | {event['result']} | "
                    f"{event['auth_method']} | {user} | "
                    f"{event['source_ip']} | {event['line_number']} |"
                )
            lines.append("")

    lines.append(
        "_Generated locally by auth-log-sentinel. Findings are heuristics "
        "for review, not proof of compromise — see the README limitations._"
    )
    lines.append("")
    return "\n".join(lines)
