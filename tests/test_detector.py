import unittest
from datetime import datetime, timedelta

from auth_log_sentinel.detector import (
    detect_brute_force,
    detect_rapid_ip_switching,
)
from auth_log_sentinel.parser import AuthEvent

BASE = datetime(2026, 12, 24, 10, 0, 0)


def make_event(offset_seconds, *, result="failed", user="admin",
               ip="203.0.113.45", line=1):
    return AuthEvent(
        timestamp=BASE + timedelta(seconds=offset_seconds),
        username=user,
        source_ip=ip,
        result=result,
        auth_method="password",
        invalid_user=False,
        line_number=line,
    )


class TestBruteForce(unittest.TestCase):
    def test_burst_at_threshold_is_flagged_with_all_events(self):
        events = [make_event(t, line=i + 1)
                  for i, t in enumerate([0, 40, 80, 120, 160, 200, 240])]
        incidents = detect_brute_force(events, threshold=5, window_seconds=300)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0].count, 7)
        self.assertEqual(incidents[0].username, "admin")
        self.assertEqual(incidents[0].source_ips, ("203.0.113.45",))
        self.assertEqual(incidents[0].severity, "medium")

    def test_below_threshold_is_not_flagged(self):
        events = [make_event(t) for t in [0, 60, 120, 180]]
        self.assertEqual(detect_brute_force(events, threshold=5), [])

    def test_spread_out_failures_are_not_flagged(self):
        # 5 failures, but never 5 inside any 300-second window.
        events = [make_event(t) for t in [0, 200, 400, 600, 800]]
        self.assertEqual(
            detect_brute_force(events, threshold=5, window_seconds=300), []
        )

    def test_window_boundary_is_inclusive(self):
        events = [make_event(t) for t in [0, 75, 150, 225, 300]]
        incidents = detect_brute_force(events, threshold=5, window_seconds=300)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0].count, 5)

    def test_separate_bursts_are_separate_incidents(self):
        burst_a = [make_event(t) for t in [0, 30, 60, 90, 120]]
        burst_b = [make_event(3600 + t) for t in [0, 30, 60, 90, 120]]
        incidents = detect_brute_force(burst_a + burst_b, threshold=5)
        self.assertEqual(len(incidents), 2)

    def test_failures_split_across_ips_do_not_combine(self):
        events = (
            [make_event(t, ip="203.0.113.1") for t in [0, 30, 60]]
            + [make_event(t, ip="203.0.113.2") for t in [0, 30, 60]]
        )
        self.assertEqual(detect_brute_force(events, threshold=5), [])

    def test_successes_do_not_count_toward_brute_force(self):
        events = [make_event(t, result="success") for t in [0, 30, 60, 90, 120]]
        self.assertEqual(detect_brute_force(events, threshold=5), [])

    def test_large_burst_is_high_severity(self):
        events = [make_event(t * 20) for t in range(10)]
        incidents = detect_brute_force(events, threshold=5, window_seconds=300)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0].severity, "high")

    def test_invalid_settings_raise(self):
        with self.assertRaises(ValueError):
            detect_brute_force([], threshold=1)
        with self.assertRaises(ValueError):
            detect_brute_force([], window_seconds=0)


class TestRapidIpSwitching(unittest.TestCase):
    def test_switch_within_window_is_flagged(self):
        events = [
            make_event(0, result="success", user="keidran", ip="192.168.1.20"),
            make_event(328, result="success", user="keidran", ip="198.51.100.23"),
        ]
        incidents = detect_rapid_ip_switching(events, window_seconds=600)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0].count, 2)
        self.assertEqual(
            set(incidents[0].source_ips), {"192.168.1.20", "198.51.100.23"}
        )

    def test_same_ip_never_flags(self):
        events = [
            make_event(0, result="success", user="keidran", ip="192.168.1.20"),
            make_event(60, result="success", user="keidran", ip="192.168.1.20"),
        ]
        self.assertEqual(detect_rapid_ip_switching(events), [])

    def test_slow_switch_does_not_flag(self):
        events = [
            make_event(0, result="success", user="keidran", ip="192.168.1.20"),
            make_event(601, result="success", user="keidran", ip="198.51.100.23"),
        ]
        self.assertEqual(
            detect_rapid_ip_switching(events, window_seconds=600), []
        )

    def test_chain_of_switches_merges_into_one_incident(self):
        events = [
            make_event(0, result="success", user="keidran", ip="192.0.2.1"),
            make_event(120, result="success", user="keidran", ip="192.0.2.2"),
            make_event(240, result="success", user="keidran", ip="192.0.2.1"),
        ]
        incidents = detect_rapid_ip_switching(events, window_seconds=600)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0].count, 3)
        self.assertEqual(len(incidents[0].source_ips), 2)

    def test_separate_switches_are_separate_incidents(self):
        events = [
            make_event(0, result="success", user="keidran", ip="192.0.2.1"),
            make_event(120, result="success", user="keidran", ip="192.0.2.2"),
            make_event(7200, result="success", user="keidran", ip="192.0.2.1"),
            make_event(7320, result="success", user="keidran", ip="192.0.2.2"),
        ]
        incidents = detect_rapid_ip_switching(events, window_seconds=600)
        self.assertEqual(len(incidents), 2)

    def test_different_users_do_not_combine(self):
        events = [
            make_event(0, result="success", user="keidran", ip="192.0.2.1"),
            make_event(60, result="success", user="deploy", ip="192.0.2.2"),
        ]
        self.assertEqual(detect_rapid_ip_switching(events), [])

    def test_failed_logins_do_not_count_as_switches(self):
        events = [
            make_event(0, result="success", user="keidran", ip="192.0.2.1"),
            make_event(60, result="failed", user="keidran", ip="192.0.2.2"),
        ]
        self.assertEqual(detect_rapid_ip_switching(events), [])


if __name__ == "__main__":
    unittest.main()
