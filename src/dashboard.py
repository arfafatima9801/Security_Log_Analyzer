"""Generate the project's HTML dashboard from real analysis results.

The dashboard is a report view, not a separate analysis engine. It displays
the same events, malformed records, and alerts produced by the command-line
pipeline, so the teacher can reproduce every number from the saved CSV output
and the documented run command.
"""

import html
import json
from collections import Counter
from pathlib import Path


def _escape(value):
    return html.escape(str(value), quote=True)


def create_dashboard(events, bad_records, alerts, output_path, input_path=""):
    """Write a self-contained dashboard HTML file and return its path."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    severity_counts = Counter(alert["severity"] for alert in alerts)
    rule_counts = Counter(alert["rule_id"] for alert in alerts)
    event_counts = Counter(event["event_type"] for event in events)

    alert_rows = []
    for alert in alerts:
        evidence_items = "".join(
            f"<li>{_escape(item)}</li>"
            for item in alert["evidence"].split("; ")
            if item
        )
        alert_rows.append(
            f"""
            <tr class="alert-row" data-rule="{_escape(alert['rule_id'])}"
                data-severity="{_escape(alert['severity'])}">
              <td>{_escape(alert['alert_id'])}</td>
              <td>{_escape(alert['timestamp'])}</td>
              <td><strong>{_escape(alert['rule_id'])}</strong><br>
                  {_escape(alert['rule_name'])}</td>
              <td class="{_escape(alert['severity'].lower())}">
                  {_escape(alert['severity'])}</td>
              <td>{_escape(alert['affected_entity'])}</td>
              <td>{_escape(alert['reason'])}
                <details><summary>Evidence</summary>
                  <ul>{evidence_items}</ul>
                </details>
              </td>
              <td>{_escape(alert['status'])}</td>
            </tr>
            """
        )

    bad_rows = "".join(
        f"<tr><td>{_escape(record['line'])}</td>"
        f"<td>{_escape(record['reason'])}</td>"
        f"<td><code>{_escape(record['raw'])}</code></td></tr>"
        for record in bad_records
    ) or '<tr><td colspan="3">No malformed records.</td></tr>'

    event_rows = "".join(
        f"<tr><td>{_escape(event['timestamp'])}</td>"
        f"<td>{_escape(event['event_type'])}</td>"
        f"<td>{_escape(event['username'])}</td>"
        f"<td>{_escape(event['source_ip'])}</td>"
        f"<td>{_escape(event['message'])}</td></tr>"
        for event in events
    )

    summary = {
        "valid_records": len(events),
        "bad_records": len(bad_records),
        "alerts": len(alerts),
        "severity_counts": dict(sorted(severity_counts.items())),
        "rule_counts": dict(sorted(rule_counts.items())),
        "event_counts": dict(sorted(event_counts.items())),
    }

    document = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Security Log Analyzer Dashboard</title>
<style>
*{{box-sizing:border-box}}
body{{margin:0;font-family:Arial,Helvetica,sans-serif;background:#f6f3fb;color:#24152e;line-height:1.5}}
header{{background:linear-gradient(135deg,#24152e,#6d28a8);color:white;padding:32px 22px}}
.wrap{{max-width:1180px;margin:auto;padding:22px}}
h1{{margin:0 0 8px}} h2{{color:#4c1d95;margin-top:34px}}
.stats,.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px}}
.card{{background:white;border:1px solid #e4d7f5;border-radius:16px;padding:18px;box-shadow:0 4px 16px rgba(76,29,149,.08)}}
.big{{font-size:38px;font-weight:bold;color:#6d28a8}}
.pipeline{{display:flex;flex-wrap:wrap;gap:9px;align-items:center}}
.stage{{background:white;border:2px solid #c4b5fd;border-radius:13px;padding:12px 14px;font-weight:bold}}
.arrow{{color:#6d28a8;font-size:22px}}
button{{border:2px solid #c4b5fd;background:white;color:#4c1d95;border-radius:999px;padding:9px 15px;font-weight:bold;cursor:pointer;margin:0 7px 10px 0}}
button.active,button:hover{{background:#6d28a8;color:white}}
table{{width:100%;border-collapse:collapse;background:white}}
th,td{{padding:10px;border-bottom:1px solid #e4d7f5;text-align:left;vertical-align:top}}
th{{background:#4c1d95;color:white}}
.high{{color:#b00020;font-weight:bold}} .medium{{color:#a15c00;font-weight:bold}}
code{{background:#ede9fe;border-radius:5px;padding:2px 5px;word-break:break-word}}
details{{margin-top:8px}} summary{{cursor:pointer;color:#6d28a8;font-weight:bold}}
.note{{background:#fff7ed;border:1px solid #fed7aa;border-radius:14px;padding:16px}}
.scroll{{overflow:auto;border-radius:14px}}
</style>
</head>
<body>
<header><div class="wrap" style="padding:0">
<h1>Security Log Analyzer Dashboard</h1>
<p>Evidence-backed alerts generated from <code>{_escape(input_path)}</code>.</p>
<p>Alerts are indicators for investigation, not proof that an attack happened.</p>
</div></header>
<main class="wrap">
<section class="stats">
<div class="card"><div class="big">{len(events)}</div><strong>Valid events</strong></div>
<div class="card"><div class="big">{len(bad_records)}</div><strong>Malformed records</strong></div>
<div class="card"><div class="big">{len(alerts)}</div><strong>Alerts generated</strong></div>
<div class="card"><div class="big">{severity_counts.get('HIGH', 0)}</div><strong>High severity</strong></div>
<div class="card"><div class="big">{severity_counts.get('MEDIUM', 0)}</div><strong>Medium severity</strong></div>
</section>

<h2>How the system processed this file</h2>
<div class="pipeline">
<span class="stage">Input logs</span><span class="arrow">→</span>
<span class="stage">Parser</span><span class="arrow">→</span>
<span class="stage">Normalizer</span><span class="arrow">→</span>
<span class="stage">5 detection rules</span><span class="arrow">→</span>
<span class="stage">Alerts</span><span class="arrow">→</span>
<span class="stage">CSV + dashboard</span>
</div>

<h2>Detection rules</h2>
<section class="grid">
<div class="card"><h3>R1 Repeated failed logins</h3><p>5 failures for one username + IP in 10 minutes.</p><strong>{rule_counts.get('R1', 0)} alert(s)</strong></div>
<div class="card"><h3>R2 Success after failures</h3><p>Success after at least 3 failures in 10 minutes.</p><strong>{rule_counts.get('R2', 0)} alert(s)</strong></div>
<div class="card"><h3>R3 Privileged account change</h3><p>Account creation or privilege change.</p><strong>{rule_counts.get('R3', 0)} alert(s)</strong></div>
<div class="card"><h3>R4 Unusual activity volume</h3><p>More than 20 events from one IP in 5 minutes.</p><strong>{rule_counts.get('R4', 0)} alert(s)</strong></div>
<div class="card"><h3>R5 Repeated access denied</h3><p>4 denied events for one username + IP in 10 minutes.</p><strong>{rule_counts.get('R5', 0)} alert(s)</strong></div>
</section>

<h2>Alerts</h2>
<div id="filters">
<button class="active" data-filter="ALL">All</button>
<button data-filter="R1">R1</button><button data-filter="R2">R2</button>
<button data-filter="R3">R3</button><button data-filter="R4">R4</button>
<button data-filter="R5">R5</button>
</div>
<div class="scroll"><table>
<thead><tr><th>Alert</th><th>Time</th><th>Rule</th><th>Severity</th>
<th>Affected entity</th><th>Reason and evidence</th><th>Status</th></tr></thead>
<tbody>{''.join(alert_rows) or '<tr><td colspan="7">No alerts generated.</td></tr>'}</tbody>
</table></div>

<h2>Malformed records</h2>
<div class="scroll"><table>
<thead><tr><th>Line</th><th>Reason</th><th>Raw record</th></tr></thead>
<tbody>{bad_rows}</tbody>
</table></div>

<h2>Normalized events</h2>
<div class="scroll"><table>
<thead><tr><th>Timestamp</th><th>Event type</th><th>Username</th>
<th>Source IP</th><th>Message</th></tr></thead>
<tbody>{event_rows}</tbody>
</table></div>

<div class="note"><strong>Reproducibility:</strong> This dashboard was generated
by the same pipeline that saved <code>output/alerts.csv</code>. Re-running the
documented command regenerates both outputs from the input log file.</div>
<script>
const summary = {json.dumps(summary)};
document.querySelectorAll('#filters button').forEach(button => {{
  button.addEventListener('click', () => {{
    document.querySelectorAll('#filters button').forEach(item =>
      item.classList.toggle('active', item === button));
    document.querySelectorAll('.alert-row').forEach(row => {{
      row.style.display =
        button.dataset.filter === 'ALL' || row.dataset.rule === button.dataset.filter
          ? '' : 'none';
    }});
  }});
}});
</script>
</body>
</html>
"""

    path.write_text(document, encoding="utf-8")
    return str(path)
