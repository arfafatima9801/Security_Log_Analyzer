"""Detection thresholds for the Security Log Analyzer.

Thresholds are kept here, outside the rule code, so the team and teacher can
review or change detection behaviour in one place. A threshold is a balance:
too low creates false positives, while too high can miss suspicious activity.
Time windows are measured in minutes.
"""

CONFIG = {
    # R1: repeated failed logins for one username + source IP.
    "r1_failed_login_threshold": 5,
    "r1_window_minutes": 10,
    "r1_severity": "HIGH",
    # R2: successful login after repeated failures for one username + IP.
    "r2_failed_login_threshold": 3,
    "r2_window_minutes": 10,
    "r2_severity": "HIGH",
    # R3: account creation / privilege change (implemented by Arfa).
    "r3_account_created_severity": "MEDIUM",
    "r3_privilege_change_severity": "HIGH",
    # R4: unusual volume from one source IP (implemented by Arfa).
    # Trigger when the count is greater than this threshold in the window.
    "r4_event_threshold": 20,
    "r4_window_minutes": 5,
    "r4_severity": "MEDIUM",
    # R5: repeated access denied for one username + IP (implemented by Arfa).
    "r5_access_denied_threshold": 4,
    "r5_window_minutes": 10,
    "r5_severity": "MEDIUM",
}
