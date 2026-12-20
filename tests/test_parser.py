import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.parser import parse_file, parse_line


class TestParser(unittest.TestCase):
    def test_valid_record_with_quoted_comma(self):
        status, record = parse_line(
            '2026-12-01 09:00:00,LOGIN_SUCCESS,dave,192.168.1.20,'
            '"Login successful, MFA verified"',
            2,
        )
        self.assertEqual(status, "ok")
        self.assertEqual(record[1], "LOGIN_SUCCESS")
        self.assertEqual(record[4], "Login successful, MFA verified")

    def test_malformed_records_are_reported_not_raised(self):
        cases = [
            ("", "blank line"),
            (
                "2026-13-01 09:00:00,LOGIN_FAIL,alice,192.168.1.10,Bad month",
                "invalid timestamp",
            ),
            (
                "2026-12-01 09:00:00,LOGIN_FAIL,alice,192.168.1.10",
                "expected 5 fields",
            ),
            (
                "2026-12-01 09:00:00,UNKNOWN,alice,192.168.1.10,Bad type",
                "unknown event type",
            ),
            (
                "2026-12-01 09:00:00,LOGIN_FAIL,alice,999.999.999.999,Bad IP",
                "invalid source_ip",
            ),
        ]
        for line, expected_reason in cases:
            with self.subTest(line=line):
                status, error = parse_line(line, 10)
                self.assertEqual(status, "bad")
                self.assertIn(expected_reason, error["reason"])

    def test_sample_dataset_counts(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        valid, bad = parse_file(os.path.join(root, "data", "sample_logs.csv"))
        self.assertEqual(len(valid), 45)
        self.assertEqual(len(bad), 5)


if __name__ == "__main__":
    unittest.main()
