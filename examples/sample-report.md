# Auth Log Sentinel — Incident Report

Source file: `samples/auth.log`

## Summary

| Metric | Count |
| --- | ---: |
| Total lines read | 21 |
| Parsed SSH auth events | 15 |
| Ignored lines (not SSH auth events) | 6 |
| Failed logins | 10 |
| Successful logins | 5 |
| Unique source IPs | 6 |
| Unique usernames | 4 |
| Incidents flagged | 2 |

## Detection settings

- Brute force: at least 5 failed logins for the same IP + username within 300 seconds (sliding window).
- Rapid IP switch: successful logins for the same username from different IPs within 600 seconds of each other.

## Incidents

### 1. Rapid IP switch: `keidran` logged in successfully from 2 IPs (192.168.1.20, 198.51.100.23)

- Type: `rapid_ip_switch`
- Severity: medium
- Username: `keidran`
- Source IP(s): 192.168.1.20, 198.51.100.23
- Events: 2
- First seen: 2026-12-24 09:00:12  Last seen: 2026-12-24 09:05:40
- Evidence line numbers: 5, 7

| Time | Result | Method | User | Source IP | Line |
| --- | --- | --- | --- | --- | ---: |
| 2026-12-24 09:00:12 | success | password | keidran | 192.168.1.20 | 5 |
| 2026-12-24 09:05:40 | success | publickey | keidran | 198.51.100.23 | 7 |

### 2. Brute force: 7 failed logins for `admin` from 203.0.113.45

- Type: `brute_force`
- Severity: medium
- Username: `admin`
- Source IP(s): 203.0.113.45
- Events: 7
- First seen: 2026-12-24 10:00:03  Last seen: 2026-12-24 10:04:10
- Evidence line numbers: 10, 11, 12, 13, 14, 15, 16

| Time | Result | Method | User | Source IP | Line |
| --- | --- | --- | --- | --- | ---: |
| 2026-12-24 10:00:03 | failed | password | admin (invalid user) | 203.0.113.45 | 10 |
| 2026-12-24 10:00:41 | failed | password | admin (invalid user) | 203.0.113.45 | 11 |
| 2026-12-24 10:01:19 | failed | password | admin (invalid user) | 203.0.113.45 | 12 |
| 2026-12-24 10:02:02 | failed | password | admin (invalid user) | 203.0.113.45 | 13 |
| 2026-12-24 10:02:47 | failed | password | admin (invalid user) | 203.0.113.45 | 14 |
| 2026-12-24 10:03:31 | failed | password | admin (invalid user) | 203.0.113.45 | 15 |
| 2026-12-24 10:04:10 | failed | password | admin (invalid user) | 203.0.113.45 | 16 |

_Generated locally by auth-log-sentinel. Findings are heuristics for review, not proof of compromise — see the README limitations._
