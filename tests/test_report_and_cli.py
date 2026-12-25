import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from auth_log_sentinel.cli import main
from auth_log_sentinel.detector import detect_brute_force
from auth_log_sentinel.parser import parse_lines
from auth_log_sentinel.report import build_report, render_markdown

SAMPLE_LINES = [
    "Dec 24 09:00:12 host sshd[1]: Accepted password for keidran "
    "from 192.168.1.20 port 51234 ssh2",
] + [
    f"Dec 24 10:0{i}:00 host sshd[{10 + i}]: Failed password for invalid "
    f"user admin from 203.0.113.45 port 4200{i} ssh2"
    for i in range(5)
]


class TestReport(unittest.TestCase):
    def test_report_summary_and_markdown(self):
        events, ignored = parse_lines(SAMPLE_LINES, year=2026)
        incidents = detect_brute_force(events, threshold=5, window_seconds=300)
        report = build_report(
            source_name="sample.log",
            total_lines=len(SAMPLE_LINES),
            ignored_lines=ignored,
            events=events,
            incidents=incidents,
            brute_threshold=5,
            brute_window_seconds=300,
            ip_switch_window_seconds=600,
        )
        summary = report["summary"]
        self.assertEqual(summary["parsed_auth_events"], 6)
        self.assertEqual(summary["failed_logins"], 5)
        self.assertEqual(summary["successful_logins"], 1)
        self.assertEqual(summary["incidents"], 1)
        self.assertEqual(report["incidents"][0]["type"], "brute_force")
        self.assertEqual(
            report["incidents"][0]["evidence_line_numbers"], [2, 3, 4, 5, 6]
        )

        markdown = render_markdown(report)
        self.assertIn("# Auth Log Sentinel", markdown)
        self.assertIn("Brute force: 5 failed logins", markdown)
        self.assertIn("203.0.113.45", markdown)

    def test_empty_report_says_no_incidents(self):
        report = build_report(
            source_name="empty.log",
            total_lines=0,
            ignored_lines=0,
            events=[],
            incidents=[],
            brute_threshold=5,
            brute_window_seconds=300,
            ip_switch_window_seconds=600,
        )
        self.assertIn("No incidents flagged", render_markdown(report))


class TestCli(unittest.TestCase):
    def test_cli_writes_json_and_markdown_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            log_path = tmp_path / "auth.log"
            log_path.write_text("\n".join(SAMPLE_LINES) + "\n", encoding="utf-8")
            json_path = tmp_path / "report.json"
            md_path = tmp_path / "report.md"

            with redirect_stderr(io.StringIO()):
                exit_code = main(
                    [
                        str(log_path),
                        "--year", "2026",
                        "--json-out", str(json_path),
                        "--md-out", str(md_path),
                    ]
                )
            self.assertEqual(exit_code, 0)

            report = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(report["summary"]["incidents"], 1)
            self.assertIn(
                "Brute force", md_path.read_text(encoding="utf-8")
            )

    def test_cli_prints_markdown_to_stdout_without_output_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "auth.log"
            log_path.write_text("\n".join(SAMPLE_LINES) + "\n", encoding="utf-8")
            stdout = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                exit_code = main([str(log_path), "--year", "2026"])
            self.assertEqual(exit_code, 0)
            self.assertIn("# Auth Log Sentinel", stdout.getvalue())

    def test_cli_missing_file_returns_error_code(self):
        with redirect_stderr(io.StringIO()):
            exit_code = main(["/nonexistent/path/auth.log"])
        self.assertEqual(exit_code, 2)


if __name__ == "__main__":
    unittest.main()
