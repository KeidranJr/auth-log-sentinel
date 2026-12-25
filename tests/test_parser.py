import unittest
from datetime import datetime

from auth_log_sentinel.parser import parse_line, parse_lines


class TestParseLine(unittest.TestCase):
    def test_failed_password_for_invalid_user(self):
        line = (
            "Dec 24 10:00:03 host sshd[1301]: Failed password for invalid "
            "user admin from 203.0.113.45 port 42001 ssh2"
        )
        event = parse_line(line, line_number=7, year=2026)
        self.assertIsNotNone(event)
        self.assertEqual(event.timestamp, datetime(2026, 12, 24, 10, 0, 3))
        self.assertEqual(event.username, "admin")
        self.assertEqual(event.source_ip, "203.0.113.45")
        self.assertEqual(event.result, "failed")
        self.assertEqual(event.auth_method, "password")
        self.assertTrue(event.invalid_user)
        self.assertEqual(event.line_number, 7)

    def test_accepted_publickey(self):
        line = (
            "Dec 24 09:05:40 host sshd[1219]: Accepted publickey for "
            "keidran from 198.51.100.23 port 51310 ssh2"
        )
        event = parse_line(line, line_number=1, year=2026)
        self.assertIsNotNone(event)
        self.assertEqual(event.result, "success")
        self.assertEqual(event.auth_method, "publickey")
        self.assertFalse(event.invalid_user)

    def test_iso_timestamp_ignores_supplied_year(self):
        line = (
            "2025-01-02T03:04:05 host sshd[99]: Accepted password for "
            "deploy from 192.0.2.10 port 51402 ssh2"
        )
        event = parse_line(line, line_number=1, year=2026)
        self.assertIsNotNone(event)
        self.assertEqual(event.timestamp, datetime(2025, 1, 2, 3, 4, 5))

    def test_non_auth_lines_are_ignored(self):
        noise = [
            "Dec 24 08:59:01 host CRON[812]: (root) CMD (run-parts /etc/cron.hourly)",
            "Dec 24 09:00:12 host sshd[1201]: pam_unix(sshd:session): "
            "session opened for user keidran(uid=1000) by (uid=0)",
            "# a comment line",
        ]
        for line in noise:
            self.assertIsNone(parse_line(line, line_number=1, year=2026))


class TestParseLines(unittest.TestCase):
    def test_counts_ignored_and_sorts_by_time(self):
        lines = [
            "Dec 24 10:01:00 host sshd[2]: Failed password for keidran "
            "from 192.0.2.44 port 1 ssh2",
            "",
            "not a log line at all",
            "Dec 24 10:00:00 host sshd[1]: Accepted password for keidran "
            "from 192.168.1.20 port 2 ssh2",
        ]
        events, ignored = parse_lines(lines, year=2026)
        self.assertEqual(ignored, 1)  # blank lines are not counted
        self.assertEqual([e.result for e in events], ["success", "failed"])
        self.assertEqual([e.line_number for e in events], [4, 1])


if __name__ == "__main__":
    unittest.main()
