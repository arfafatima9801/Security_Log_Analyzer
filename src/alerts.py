"""Convert detection-rule matches into complete alerts.

A rule match says that a pattern was found. An alert is the record an analyst
reviews: it adds a unique ID and a status while keeping the rule, severity,
affected entity, reason, and evidence together for investigation.
"""

ALERT_FIELDS = [
    "alert_id",
    "timestamp",
    "rule_id",
    "rule_name",
    "severity",
    "username",
    "source_ip",
    "affected_entity",
    "event_count",
    "reason",
    "evidence",
    "status",
]


def create_alerts(matches):
    """Return alert dictionaries sorted by timestamp and rule ID."""
    ordered_matches = sorted(
        matches, key=lambda match: (match["timestamp"], match["rule_id"])
    )

    alerts = []
    for number, match in enumerate(ordered_matches, start=1):
        alerts.append(
            {
                "alert_id": f"ALERT-{number:04d}",
                "timestamp": match["timestamp"],
                "rule_id": match["rule_id"],
                "rule_name": match["rule_name"],
                "severity": match["severity"],
                "username": match["username"],
                "source_ip": match["source_ip"],
                "affected_entity": match["affected_entity"],
                "event_count": match["event_count"],
                "reason": match["reason"],
                "evidence": match["evidence"],
                "status": "NEW",
            }
        )
    return alerts
