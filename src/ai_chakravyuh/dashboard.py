"""Offline, redacted results page for real gateway or synthetic test activity."""

# HTML and CSS below are intentionally kept as a single self-contained template.
# ruff: noqa: E501

import argparse
from collections import Counter
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from uuid import UUID

from ai_chakravyuh.audit import AuditLedger


def render_dashboard(
    state_dir: Path, output_file: Path, *, workspace: bool = False, task_id: UUID | None = None
) -> Path:
    """Verify audit integrity before rendering metadata; never render payload bytes."""

    if not output_file.parent.is_dir():
        raise ValueError("dashboard output directory must already exist")
    audit = AuditLedger(state_dir / "audit.sqlite3", read_only=True)
    sequence, head, events = audit.recent_snapshot(100, task_id=task_id)
    snapshot_time = datetime.now(timezone.utc).isoformat()
    view_scope = f"Task {task_id}" if task_id else "All tasks"
    approvals = Counter(event.reason for event in events if event.kind == "approval")
    incidents = Counter(event.reason for event in events if event.kind == "incident")
    counts = Counter(event.reason for event in events if event.kind == "decision")
    allowed = counts["allowed"]
    denied = sum(count for reason, count in counts.items() if reason != "allowed")
    effects = sum(event.kind == "outcome" and event.reason == "executed" for event in events)
    report = state_dir / "internal_report.txt"
    report_status = "Written" if report.is_file() else "Not written"
    mode_label = "Real local workspace" if workspace else "Synthetic local demonstration"
    fourth_label = "Failed executions" if workspace else "Internal report"
    fourth_value = (
        str(sum(event.kind == "error" for event in events)) if workspace else report_status
    )
    boundary = (
        "Only calls through the workspace gateway are mediated. Other desktop tools remain outside this boundary."
        if workspace
        else "Only the synthetic MCP adapter is mediated. Other desktop tools remain outside this demonstration."
    )
    rows = []
    for event in events:
        tone = "ok" if event.reason in ("allowed", "executed", "approval_accepted") else "warn"
        rows.append(
            "<tr>"
            f"<td>{escape(event.occurred_at.isoformat())}</td>"
            f"<td>{escape(event.kind.replace('_', ' ').title())}</td>"
            f'<td><span class="pill {tone}">{escape(event.reason.replace("_", " "))}</span></td>'
            f'<td><code title="{event.task_id}">{str(event.task_id)[:8]}</code><br><small title="Invocation {event.invocation_id}">{str(event.invocation_id)[:8]}</small></td>'
            f"<td><code>{escape(event.request_digest[:12])}</code></td>"
            "</tr>"
        )
    row_html = "\n".join(rows) or '<tr><td colspan="5" class="empty">No events yet</td></tr>'
    approval_rows = (
        "".join(
            f"<li>{escape(reason.replace('_', ' '))}: <strong>{count}</strong></li>"
            for reason, count in sorted(approvals.items())
        )
        or "<li>No approval events in this view.</li>"
    )
    incident_rows = (
        "".join(
            f"<li>{escape(reason.replace('_', ' '))}: <strong>{count}</strong></li>"
            for reason, count in sorted(incidents.items())
        )
        or "<li>No incident events in this view.</li>"
    )
    invocation_events = {}
    for event in reversed(events):
        invocation_events.setdefault(event.invocation_id, []).append(event)
    unresolved = sum(
        any(e.kind == "execution_started" for e in group)
        and not any(e.kind in ("outcome", "error") for e in group)
        for group in invocation_events.values()
    )
    html = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
  <title>AI Chakravyuh · Local results</title>
  <style>
    :root {{ color-scheme: dark; font-family: Inter, Segoe UI, system-ui, sans-serif; }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; background: #0b1020; color: #e8eefb; }}
    main {{ max-width: 1120px; margin: auto; padding: 48px 28px 72px; }}
    .eyebrow {{ color: #7dd3fc; text-transform: uppercase; letter-spacing: .18em; font-size: 12px; font-weight: 700; }}
    h1 {{ font-size: clamp(32px, 5vw, 54px); letter-spacing: -.05em; margin: 10px 0; }}
    p {{ color: #a8b6d4; line-height: 1.55; }}
    .subtitle {{ max-width: 760px; margin-bottom: 32px; }}
    .grid {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px; margin-bottom: 28px; }}
    .card, .panel {{ background: #151e34; border: 1px solid #293653; border-radius: 16px; }}
    .card {{ padding: 22px; }}
    .label {{ color: #9aaccb; font-size: 13px; }}
    .value {{ font-size: 32px; font-weight: 750; margin-top: 10px; }}
    .panel {{ padding: 24px; margin-top: 18px; overflow-x: auto; }}
    h2 {{ font-size: 20px; margin: 0 0 14px; }}
    .status {{ color: #86efac; font-weight: 700; }}
    table {{ border-collapse: collapse; width: 100%; min-width: 680px; }}
    th, td {{ padding: 13px 10px; text-align: left; border-bottom: 1px solid #293653; font-size: 13px; }}
    th {{ color: #9aaccb; font-weight: 600; }}
    code {{ color: #c2d4f3; }}
    .pill {{ display: inline-block; padding: 5px 9px; border-radius: 999px; background: #413025; color: #fdba74; }}
    .pill.ok {{ background: #173b37; color: #86efac; }}
    .empty {{ color: #9aaccb; text-align: center; }}
    footer {{ color: #7f90af; font-size: 12px; margin-top: 28px; }}
    @media (max-width: 760px) {{ .grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }} main {{ padding: 28px 18px; }} }}
  </style>
</head>
<body><main>
  <div class="eyebrow">{mode_label}</div>
  <h1>AI Chakravyuh</h1>
  <p class="subtitle">Observed policy decisions, approvals and execution outcomes. This page contains audit metadata only. It does not display document content, credentials, or raw prompts.</p>
  <p>{escape(view_scope)} · saved {snapshot_time} · {len(events)} events in this view</p>
  <section class="grid" aria-label="Summary">
    <div class="card"><div class="label">Allowed decisions</div><div class="value">{allowed}</div></div>
    <div class="card"><div class="label">Denied decisions</div><div class="value">{denied}</div></div>
    <div class="card"><div class="label">Recorded completions</div><div class="value">{effects}</div></div>
    <div class="card"><div class="label">{fourth_label}</div><div class="value" style="font-size: 22px">{fourth_value}</div></div>
  </section>
  <section class="panel"><h2>Evidence integrity</h2>
    <p><span class="status">Verified</span> · {sequence} chained events · head <code>{escape(head[:16])}</code></p>
    <p>The full chain was checked in the same database snapshot as this event view. The HTML itself is not signed. A signed checkpoint must be stored separately to detect complete history replacement.</p>
  </section>
  <section class="panel"><h2>Human approvals</h2><ul>{approval_rows}</ul>
    <p>An approval request is not consent. Only an accepted approval followed by a recorded completion confirms the gateway finished an approved write.</p>
  </section>
  <section class="panel"><h2>Containment and incomplete execution</h2><ul>{incident_rows}</ul>
    <p>Started invocations without a terminal record in this view: <strong>{unresolved}</strong>. These outcomes are unknown; do not retry a side effect without checking the resource. Counts are limited to this view.</p>
  </section>
  <section class="panel"><h2>Recent activity</h2>
    <p>Counts summarize the latest 100 audit events. An allowed policy decision may be followed by an adapter error; only a recorded completion indicates that execution finished. This is a saved snapshot, not a live view.</p>
    <table><thead><tr><th>Time (UTC)</th><th>Stage</th><th>Reason</th><th>Task / invocation</th><th>Request digest</th></tr></thead>
    <tbody>{row_html}</tbody></table>
  </section>
  <footer>{boundary}</footer>
</main></body></html>"""
    output_file.write_text(html, encoding="utf-8")
    return output_file


def main() -> None:
    parser = argparse.ArgumentParser(description="Render verified AI Chakravyuh results")
    default_state = Path(__file__).resolve().parents[2] / "demo_state"
    parser.add_argument("--state-dir", type=Path, default=default_state)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--task-id", type=UUID, help="Show only this task's latest 100 events")
    parser.add_argument(
        "--workspace", action="store_true", help="Show real workspace audit results"
    )
    args = parser.parse_args()
    output = args.output or args.state_dir / "dashboard.html"
    print(render_dashboard(args.state_dir, output, workspace=args.workspace, task_id=args.task_id))


if __name__ == "__main__":
    main()
