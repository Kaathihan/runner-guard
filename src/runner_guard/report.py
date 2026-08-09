"""JSON and Markdown supply-chain audit report renderers."""

from __future__ import annotations

import json
import shlex
from pathlib import Path

from runner_guard.models import AuditReport


def render_json_report(report: AuditReport) -> str:
    """Serialize an AuditReport to formatted JSON."""
    return json.dumps(report.to_dict(), indent=2) + "\n"


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown_report(report: AuditReport) -> str:
    """Render an AuditReport as a GitHub-flavored Markdown audit report."""
    cmd_str = " ".join(shlex.quote(part) for part in report.command)
    status_badge = "PASS" if report.final_exit_code == 0 else "FAIL"
    summary = report.summary

    lines: list[str] = [
        f"# runner-guard Supply-Chain Audit Report ({status_badge})",
        "",
        "## Execution Summary",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Command | `{_md_escape(cmd_str)}` |",
        f"| Mode | `{report.mode}` |",
        f"| Policy | `{_md_escape(report.policy_path)}` |",
        f"| Duration | `{report.duration_seconds:.3f}s` |",
        f"| Command Exit Code | `{report.command_exit_code}` |",
        f"| Final Exit Code | `{report.final_exit_code}` |",
        f"| Egress Proxy | `{report.proxy_address or 'disabled'}` |",
        f"| Max Observed Child Processes | `{report.max_observed_children}` |",
        f"| Total Violations | `{summary.get('total_violations', 0)}` "
        f"(enforced: `{summary.get('enforced_violations', 0)}`) |",
        f"| Egress Requests | `{summary.get('egress_total', 0)}` "
        f"(allowed: `{summary.get('egress_allowed', 0)}`, "
        f"blocked: `{summary.get('egress_blocked', 0)}`, "
        f"audit-flagged: `{summary.get('egress_audit_flagged', 0)}`) |",
        f"| Scrubbed Env Vars | `{summary.get('scrubbed_env_count', 0)}` |",
        f"| Filesystem Events | `{summary.get('file_changes_count', 0)}` |",
        "",
    ]

    lines.append("## Policy Violations")
    lines.append("")
    if not report.violations:
        lines.append("No policy violations detected.")
    else:
        lines.extend(
            [
                "| Severity | Category | Enforced | Message |",
                "| --- | --- | --- | --- |",
            ]
        )
        for v in report.violations:
            lines.append(
                f"| `{v.severity}` | `{v.category}` | `{str(v.enforced).lower()}` | "
                f"{_md_escape(v.message)} |"
            )
    lines.append("")

    lines.append("## Egress Network Activity")
    lines.append("")
    if not report.egress_events:
        lines.append("No outbound HTTP/HTTPS requests intercepted.")
    else:
        lines.extend(
            [
                "| Timestamp | Method | Target | Action | Reason |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for ev in report.egress_events:
            lines.append(
                f"| `{ev.timestamp}` | `{ev.method}` | `{_md_escape(ev.host)}:{ev.port}` | "
                f"`{ev.action}` | {_md_escape(ev.reason)} |"
            )
    lines.append("")

    lines.append("## Scrubbed Environment Variables")
    lines.append("")
    if not report.scrubbed_env_vars:
        lines.append("No environment variables were scrubbed.")
    else:
        lines.extend(
            [
                "| Variable | Reason |",
                "| --- | --- |",
            ]
        )
        for item in report.scrubbed_env_vars:
            lines.append(f"| `{_md_escape(item.var_name)}` | {_md_escape(item.reason)} |")
    lines.append("")

    lines.append("## Filesystem & Sensitive-Path Events")
    lines.append("")
    if not report.file_events:
        lines.append("No workspace or sensitive-path changes detected.")
    else:
        lines.extend(
            [
                "| Category | Change | Path | Details |",
                "| --- | --- | --- | --- |",
            ]
        )
        for fe in report.file_events:
            lines.append(
                f"| `{fe.category}` | `{fe.change_type}` | `{_md_escape(fe.path)}` | "
                f"{_md_escape(fe.details)} |"
            )
    lines.append("")

    return "\n".join(lines)


def write_report_file(content: str, path: str | Path) -> Path:
    """Write rendered report content to disk, creating parent directories."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target
