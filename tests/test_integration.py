import csv
import os
import subprocess
import sys
import tempfile
import unittest
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from src.alerts import create_alerts
from src.config import CONFIG
from src.normalizer import normalize_all
from src.parser import parse_file
from src.rules import run_all_rules
from src.storage import save_alerts


class TestCompletePipeline(unittest.TestCase):
    def test_sample_logs_produce_expected_alerts(self):
        valid, bad = parse_file(os.path.join(ROOT, "data", "sample_logs.csv"))
        matches = run_all_rules(normalize_all(valid), CONFIG)
        alerts = create_alerts(matches)

        self.assertEqual(len(valid), 45)
        self.assertEqual(len(bad), 5)
        self.assertEqual(
            Counter(alert["rule_id"] for alert in alerts),
            Counter({"R1": 1, "R2": 1, "R3": 2, "R4": 1, "R5": 1}),
        )
        self.assertEqual(len(alerts), 6)
        self.assertEqual(alerts[0]["alert_id"], "ALERT-0001")
        self.assertTrue(all(alert["status"] == "NEW" for alert in alerts))
        self.assertTrue(all(alert["evidence"] for alert in alerts))

    def test_alert_storage_writes_rows_and_zero_alert_header(self):
        with tempfile.TemporaryDirectory() as directory:
            output_path = os.path.join(directory, "alerts.csv")
            save_alerts([], output_path)
            with open(output_path, newline="", encoding="utf-8") as output_file:
                rows = list(csv.reader(output_file))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0][0], "alert_id")

    def test_main_command_runs_end_to_end(self):
        with tempfile.TemporaryDirectory() as directory:
            output_path = os.path.join(directory, "alerts.csv")
            result = subprocess.run(
                [
                    sys.executable,
                    os.path.join(ROOT, "main.py"),
                    "--input",
                    os.path.join(ROOT, "data", "sample_logs.csv"),
                    "--output",
                    output_path,
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("Alerts generated: 6", result.stdout)
            with open(output_path, newline="", encoding="utf-8") as output_file:
                rows = list(csv.DictReader(output_file))
            self.assertEqual(len(rows), 6)


if __name__ == "__main__":
    unittest.main()
