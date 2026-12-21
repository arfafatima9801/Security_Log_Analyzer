import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.config import CONFIG
from src.normalizer import normalize_all
from src.parser import parse_file
from src.rules import (
    rule_r1_repeated_failed_logins,
    rule_r2_success_after_failures,
    run_all_rules,
)


def event(minute, event_type, username="alice", source_ip="203.0.113.10"):
    return {
        "timestamp": f"2026-12-01 09:{minute:02d}:00",
        "source": "unknown",
        "event_type": event_type,
        "username": username,
        "source_ip": source_ip,
        "message": "test event",
    }


class TestLoginRules(unittest.TestCase):
    def test_r1_positive_at_threshold(self):
        events = [event(minute, "LOGIN_FAIL") for minute in range(20, 25)]
        matches = rule_r1_repeated_failed_logins(events, CONFIG)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["rule_id"], "R1")
        self.assertEqual(matches[0]["severity"], "HIGH")
        self.assertEqual(matches[0]["affected_entity"], "alice@203.0.113.10")
        self.assertIn("2026-12-01 09:24:00", matches[0]["evidence"])

    def test_r1_negative_below_threshold(self):
        events = [event(minute, "LOGIN_FAIL") for minute in range(20, 24)]
        self.assertEqual(rule_r1_repeated_failed_logins(events, CONFIG), [])

    def test_r1_negative_outside_time_window(self):
        events = [
            event(minute, "LOGIN_FAIL") for minute in (0, 5, 10, 15, 20)
        ]
        self.assertEqual(rule_r1_repeated_failed_logins(events, CONFIG), [])

    def test_r2_positive_success_after_failures(self):
        events = [event(minute, "LOGIN_FAIL", "bob") for minute in range(30, 34)]
        events.append(event(34, "LOGIN_SUCCESS", "bob"))
        matches = rule_r2_success_after_failures(events, CONFIG)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["rule_id"], "R2")
        self.assertEqual(matches[0]["event_count"], 5)

    def test_r2_negative_typing_errors_then_success(self):
        events = [event(minute, "LOGIN_FAIL", "frank") for minute in (3, 4)]
        events.append(event(5, "LOGIN_SUCCESS", "frank"))
        self.assertEqual(rule_r2_success_after_failures(events, CONFIG), [])

    def test_sample_dataset_hanna_rules(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        valid, bad = parse_file(os.path.join(root, "data", "sample_logs.csv"))
        matches = run_all_rules(normalize_all(valid), CONFIG)

        self.assertEqual(len(valid), 45)
        self.assertEqual(len(bad), 5)

        rule_counts = {}
        for match in matches:
            rule_id = match["rule_id"]
            rule_counts[rule_id] = rule_counts.get(rule_id, 0) + 1

        self.assertEqual(rule_counts, {
            "R1": 1,
            "R2": 1,
            "R3": 2,
            "R4": 1,
            "R5": 1
        })