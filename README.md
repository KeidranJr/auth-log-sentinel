# Auth Log Sentinel

A small, defensive log analyzer that reads a Linux `auth.log` style file,
parses SSH login attempts, and flags two suspicious patterns for review:
brute-force bursts and rapid IP switching on successful logins. It writes
an incident report as JSON, Markdown, or both.

Built by Keidran Willis Jr. (FSU Computer Science) as a hands-on
cloud/security portfolio project. Python 3 standard library only — no
third-party dependencies, no network access, no blocking or firewall
changes. It only reads a local log file you point it at and writes local
report files.

## Quick start

From the project root:

```bash
python3 -m auth_log_sentinel samples/auth.log --year 2026 \
    --json-out report.json --md-out report.md
```

With no output flags, the Markdown report prints to stdout instead:

```bash
python3 -m auth_log_sentinel samples/auth.log --year 2026
```

Run the tests:

```bash
python3 -m unittest discover -s tests -v
```

Requires Python 3.10 or newer (developed and tested on Python 3.12).
Nothing to install.

## Sample data

`samples/auth.log` is a **synthetic** log invented for this project — it
was not captured from any real system. The IP addresses use the
documentation ranges `192.0.2.0/24`, `198.51.100.0/24`, and
`203.0.113.0/24` (TEST-NET) plus one LAN address, so nothing in it points
at a real host.

The sample contains normal logins, a couple of mistyped passwords, noise
lines (cron, session open, systemd), and two planted patterns. With the
default settings the tool parses 15 SSH auth events (10 failed,
5 successful) out of 21 lines and flags 2 incidents:

1. **Rapid IP switch** — `keidran` logs in successfully from
   `192.168.1.20` at 09:00:12 and from `198.51.100.23` at 09:05:40,
   about five and a half minutes later.
2. **Brute force** — 7 failed password attempts for the invalid user
   `admin` from `203.0.113.45` between 10:00:03 and 10:04:10.

Pre-generated output from that exact run is in
[`examples/sample-report.json`](examples/sample-report.json) and
[`examples/sample-report.md`](examples/sample-report.md).

## What it parses

Only sshd authentication result lines, in these shapes:

```
Dec 24 10:00:03 host sshd[1301]: Failed password for invalid user admin from 203.0.113.45 port 42001 ssh2
Dec 24 09:00:12 host sshd[1201]: Accepted password for keidran from 192.168.1.20 port 51234 ssh2
Dec 24 09:05:40 host sshd[1219]: Accepted publickey for keidran from 198.51.100.23 port 51310 ssh2
```

- Classic syslog timestamps (`Dec 24 09:00:12`) carry no year, so the
  `--year` flag supplies one (default: the current year).
- ISO-like timestamps (`2026-12-24T09:00:12` or `2026-12-24 09:00:12`)
  are also accepted and use their own year.
- Everything else — cron, session open/close, other services — is
  counted as an ignored line and skipped. Blank lines are skipped
  without being counted.

Each parsed event records the timestamp, username, source IP, result
(failed/success), auth method (password/publickey), whether sshd marked
the user invalid, and the 1-based line number so every finding can be
traced back to the raw log.

## Detection logic

### Brute force (sliding window)

Failures are grouped by `(source_ip, username)`. Within each group, a
two-pointer sliding window scans the failures in time order: if at least
`--brute-threshold` failures (default 5) fall inside any window of
`--brute-window-seconds` (default 300, inclusive), those failures are
flagged. Overlapping flagged windows merge into a single incident, so a
sustained burst reports every failure that took part in a dense window,
not just the first few. A gap longer than the window splits incidents,
so two separate bursts stay two incidents. Severity is `high` when an
incident holds at least twice the threshold, otherwise `medium`.

### Rapid IP switching

Successful logins are grouped by username. When two *consecutive*
successes for the same user come from different source IPs no more than
`--ip-switch-window-seconds` apart (default 600), both are flagged.
Consecutive flagged successes merge into one incident (A → B → A in quick
succession is one incident with two IPs), and a gap longer than the
window splits incidents. Same-IP logins never flag. Severity is `high`
when three or more distinct IPs appear in one incident, otherwise
`medium`.

Severity is a simple triage heuristic, not a risk score.

## CLI options

| Option | Default | Meaning |
| --- | --- | --- |
| `logfile` (positional) | — | Path to the auth.log style file to read |
| `--json-out PATH` | — | Write the JSON report to this path |
| `--md-out PATH` | — | Write the Markdown report to this path |
| `--year YYYY` | current year | Year assumed for classic syslog timestamps |
| `--brute-threshold N` | `5` | Failures per IP + username that trigger a brute-force incident |
| `--brute-window-seconds N` | `300` | Sliding window for brute-force detection |
| `--ip-switch-window-seconds N` | `600` | Max gap between same-user successes from different IPs that still flags |

Exit code is `0` on success and `2` if the log file cannot be read or a
report cannot be written. A one-line summary goes to stderr either way.

## Report format

The JSON report contains a `summary` (line/event counts, unique IPs and
usernames, incident counts by type), the `detection_settings` used, and
an `incidents` list. Each incident carries its type, severity, username,
source IPs, event count, first/last seen times, evidence line numbers,
and the full list of events behind it. The Markdown report renders the
same data as a readable document with a table per incident.

## Project structure

```
auth-log-sentinel/
├── auth_log_sentinel/
│   ├── __main__.py    # python3 -m auth_log_sentinel entry point
│   ├── cli.py         # argument parsing and orchestration
│   ├── parser.py      # auth.log line parsing -> AuthEvent records
│   ├── detector.py    # brute-force + rapid-IP-switch rules
│   └── report.py      # report dict building + Markdown rendering
├── samples/
│   └── auth.log       # synthetic sample log (see above)
├── examples/
│   ├── sample-report.json
│   └── sample-report.md
└── tests/
    ├── test_parser.py
    ├── test_detector.py
    └── test_report_and_cli.py
```

The test suite (26 tests, `unittest`) covers parsing edge cases,
threshold/window boundaries for both rules, incident merging and
splitting, report contents, and the CLI end to end including its
missing-file error path.

## Limitations

Read these before trusting a finding — or the absence of one:

- **Heuristics, not proof.** A flag means "worth a look," not
  "compromised." A clean report does not mean a host is safe.
- **An IP is not an identity.** NAT, VPN exit nodes, DHCP churn, mobile
  networks, and a user legitimately moving between home, campus, and
  phone hotspot can all look like rapid IP switching. Shared IPs can
  also blur brute-force attribution.
- **Fixed thresholds can be evaded.** Slow guessing under the threshold,
  or a distributed attack spread across many IPs or usernames, will not
  trip the brute-force rule as written (it groups by IP + username
  pair). Tuning the flags trades false positives against misses; there
  is no universally right setting.
- **Only sshd password/publickey result lines are parsed.** Other auth
  methods, other services (sudo, FTP, web logins), and non-OpenSSH log
  formats are ignored. Rotated or compressed logs (`.gz`) are not read —
  decompress first.
- **Timestamps are taken at face value.** They are treated as naive
  local times exactly as written; there is no timezone handling, and
  classic syslog lines need the correct `--year`. A log spanning New
  Year, or a host with a skewed clock, can produce misleading windows.
- **Batch analysis only.** The tool reads a finished file; it does not
  tail logs in real time, alert, block IPs, or modify anything. Pair it
  with proper tooling (fail2ban, a SIEM, cloud logging) for live
  defense.
- **Logs can lie.** If an attacker already has enough access to edit or
  delete auth logs, this tool only sees what is left. It does no
  integrity checking.
- **Privacy.** Reports contain usernames, source IPs, and timestamps
  from your log. Treat generated reports like the log itself and do not
  publish real ones.

## Possible next steps

Ideas not yet implemented: password-spraying detection (one IP, many
usernames), a "success shortly after a failure burst" rule, reading
`.gz` rotated logs, and optional GeoIP enrichment. None of these exist
in the current code.
