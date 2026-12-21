"""Rule-based detection engine.

Checkpoint rules:
- R1: repeated failed logins
- R2: successful login after repeated failures
- R3: privileged account change
- R4: unusual activity volume
- R5: repeated access denied

A match is evidence for investigation. It does not prove that an attack or
account compromise occurred.
"""

from collections import defaultdict
from datetime import datetime, timedelta


TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"


def _event_time(event):
    return datetime.strptime(event["timestamp"], TIMESTAMP_FORMAT)


def _sorted_events(events):
    return sorted(events, key=_event_time)


def _entity(event):
    return f"{event['username']}@{event['source_ip']}"


def _match(rule_id, rule_name, severity, trigger_event, evidence_events, reason):
    return {
        "rule_id": rule_id,
        "rule_name": rule_name,
        "severity": severity,
        "timestamp": trigger_event["timestamp"],
        "username": trigger_event["username"],
        "source_ip": trigger_event["source_ip"],
        "affected_entity": _entity(trigger_event),
        "event_count": len(evidence_events),
        "reason": reason,
        "evidence": "; ".join(
            f"{event['timestamp']} {event['event_type']} "
            f"{event['username']}@{event['source_ip']}"
            for event in evidence_events
        ),
    }


def rule_r1_repeated_failed_logins(events, config):
    """Detect repeated LOGIN_FAIL events for one username + source IP."""
    threshold = int(config["r1_failed_login_threshold"])
    window = timedelta(minutes=float(config["r1_window_minutes"]))
    severity = config.get("r1_severity", "HIGH")

    grouped = defaultdict(list)
    for event in _sorted_events(events):
        if event["event_type"] == "LOGIN_FAIL":
            grouped[(event["username"].lower(), event["source_ip"])].append(event)

    matches = []
    for failures in grouped.values():
        index = 0
        while index < len(failures):
            start_time = _event_time(failures[index])
            window_events = [
                event
                for event in failures[index:]
                if _event_time(event) - start_time <= window
            ]

            if len(window_events) >= threshold:
                evidence = window_events[:threshold]
                trigger = evidence[-1]
                matches.append(
                    _match(
                        "R1",
                        "Repeated failed logins",
                        severity,
                        trigger,
                        evidence,
                        (
                            f"{threshold} failed logins for "
                            f"{_entity(trigger)} within "
                            f"{config['r1_window_minutes']} minutes"
                        ),
                    )
                )
                # Skip this burst so one sequence does not create many
                # overlapping alerts for the same evidence.
                index += threshold
            else:
                index += 1

    return matches


def rule_r2_success_after_failures(events, config):
    """Detect LOGIN_SUCCESS after repeated failures for the same entity."""
    threshold = int(config["r2_failed_login_threshold"])
    window = timedelta(minutes=float(config["r2_window_minutes"]))
    severity = config.get("r2_severity", "HIGH")

    failures_by_entity = defaultdict(list)
    matches = []

    for event in _sorted_events(events):
        key = (event["username"].lower(), event["source_ip"])

        if event["event_type"] == "LOGIN_FAIL":
            failures_by_entity[key].append(event)
            continue

        if event["event_type"] != "LOGIN_SUCCESS":
            continue

        success_time = _event_time(event)
        recent_failures = [
            failure
            for failure in failures_by_entity[key]
            if timedelta(0) <= success_time - _event_time(failure) <= window
        ]

        if len(recent_failures) >= threshold:
            evidence = recent_failures + [event]
            matches.append(
                _match(
                    "R2",
                    "Successful login after repeated failures",
                    severity,
                    event,
                    evidence,
                    (
                        f"Successful login for {_entity(event)} after "
                        f"{len(recent_failures)} failed logins within "
                        f"{config['r2_window_minutes']} minutes"
                    ),
                )
            )
            # Clear the failures used for this alert. A later success needs
            # new failure evidence before it can alert again.
            failures_by_entity[key] = []

    return matches


def rule_r3_privileged_account_change(events, config):
    """Detect account creation and privilege changes for review."""
    matches = []
    for event in _sorted_events(events):
        if event["event_type"] == "ACCOUNT_CREATED":
            matches.append(
                _match(
                    "R3",
                    "Privileged account change",
                    config.get("r3_account_created_severity", "MEDIUM"),
                    event,
                    [event],
                    f"New account created: {_entity(event)}",
                )
            )
        elif event["event_type"] == "PRIVILEGE_CHANGE":
            matches.append(
                _match(
                    "R3",
                    "Privileged account change",
                    config.get("r3_privilege_change_severity", "HIGH"),
                    event,
                    [event],
                    f"Privilege change detected for {_entity(event)}",
                )
            )
    return matches


def rule_r4_unusual_activity_volume(events, config):
    """Detect more than the configured event count from one source IP."""
    threshold = int(config["r4_event_threshold"])
    window = timedelta(minutes=float(config["r4_window_minutes"]))
    severity = config.get("r4_severity", "MEDIUM")

    grouped = defaultdict(list)
    for event in _sorted_events(events):
        grouped[event["source_ip"]].append(event)

    matches = []
    for source_ip, ip_events in grouped.items():
        index = 0
        while index < len(ip_events):
            start_time = _event_time(ip_events[index])
            window_events = [
                event
                for event in ip_events[index:]
                if _event_time(event) - start_time <= window
            ]

            if len(window_events) > threshold:
                evidence = window_events[: threshold + 1]
                trigger = evidence[-1]
                match = _match(
                    "R4",
                    "Unusual activity volume",
                    severity,
                    trigger,
                    evidence,
                    (
                        f"More than {threshold} events from {source_ip} "
                        f"within {config['r4_window_minutes']} minutes"
                    ),
                )
                match["username"] = "multiple"
                match["affected_entity"] = source_ip
                matches.append(match)
                index += threshold + 1
            else:
                index += 1

    return matches


def rule_r5_repeated_access_denied(events, config):
    """Detect repeated ACCESS_DENIED events for one username + source IP."""
    threshold = int(config["r5_access_denied_threshold"])
    window = timedelta(minutes=float(config["r5_window_minutes"]))
    severity = config.get("r5_severity", "MEDIUM")

    grouped = defaultdict(list)
    for event in _sorted_events(events):
        if event["event_type"] == "ACCESS_DENIED":
            grouped[(event["username"].lower(), event["source_ip"])].append(event)

    matches = []
    for denied_events in grouped.values():
        index = 0
        while index < len(denied_events):
            start_time = _event_time(denied_events[index])
            window_events = [
                event
                for event in denied_events[index:]
                if _event_time(event) - start_time <= window
            ]

            if len(window_events) >= threshold:
                evidence = window_events[:threshold]
                trigger = evidence[-1]
                matches.append(
                    _match(
                        "R5",
                        "Repeated access denied",
                        severity,
                        trigger,
                        evidence,
                        (
                            f"{threshold} access-denied events for "
                            f"{_entity(trigger)} within "
                            f"{config['r5_window_minutes']} minutes"
                        ),
                    )
                )
                index += threshold
            else:
                index += 1

    return matches


def run_all_rules(events, config):
    """Run all five checkpoint rules and return matches by time."""
    matches = []
    matches.extend(rule_r1_repeated_failed_logins(events, config))
    matches.extend(rule_r2_success_after_failures(events, config))
    matches.extend(rule_r3_privileged_account_change(events, config))
    matches.extend(rule_r4_unusual_activity_volume(events, config))
    matches.extend(rule_r5_repeated_access_denied(events, config))
    return sorted(matches, key=lambda match: (match["timestamp"], match["rule_id"]))
