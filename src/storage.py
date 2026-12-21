"""Save alerts to a CSV file.

CSV keeps the checkpoint output easy to inspect in VS Code, Excel, or a
spreadsheet. Headers are written even when there are zero alerts, so an empty
result is still a valid, understandable output file.
"""

import csv
from pathlib import Path

from src.alerts import ALERT_FIELDS


def save_alerts(alerts, output_path):
    """Write alerts to output_path and return the path as a string."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", encoding="utf-8", newline="") as output_file:
        writer = csv.DictWriter(output_file, fieldnames=ALERT_FIELDS)
        writer.writeheader()
        for alert in alerts:
            writer.writerow({field: alert.get(field, "") for field in ALERT_FIELDS})

    return str(path)
