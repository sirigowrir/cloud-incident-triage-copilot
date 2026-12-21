"""Render structured TriageReport objects to Markdown, JSON, and Rich terminal output."""

from __future__ import annotations

from io import StringIO

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from incident_copilot.models import TriageReport

_SEVERITY_STYLES = {
    "P1": "bold white on red",
    "P2": "bold black on dark_orange",
    "P3": "bold black on yellow",
    "P4": "bold white on blue",
}

_PRIORITY_LABELS = {
    "immediate": "Immediate (0-15m)",
    "short_term": "Short-Term Mitigation",
    "follow_up": "Follow-Up / Prevention",
}


def render_json(report: TriageReport) -> str:
    """Serialize the triage report to formatted JSON."""
    return report.model_dump_json(indent=2)


def render_markdown(report: TriageReport) -> str:
    """Render the triage report as a clean, shareable Markdown incident document."""
    stats = report.stats
    lines: list[str] = [
        f"# [{report.severity}] {report.incident_title}",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| **Severity** | `{report.severity}` — {report.severity_rationale} |",
        f"| **Affected Services** | {', '.join(f'`{s}`' for s in report.affected_services) or 'N/A'} |",
        f"| **Confidence** | {int(report.confidence * 100)}% |",
        f"| **Analysis Engine** | `{report.engine}` (`{report.model or 'default'}`) |",
        f"| **Source** | `{report.source_name}` |",
        (
            f"| **Events Analyzed** | {stats.total_events} total "
            f"({stats.critical_events} critical, {stats.error_events} error, {stats.warning_events} warning) |"
        ),
        "",
        "## Probable Root Cause",
        "",
        report.probable_root_cause,
        "",
        "## Impact Summary",
        "",
        report.impact_summary,
        "",
    ]

    if report.contributing_factors:
        lines.append("## Contributing Factors")
        lines.append("")
        for factor in report.contributing_factors:
            lines.append(f"- {factor}")
        lines.append("")

    if report.key_evidence:
        lines.append("## Key Evidence")
        lines.append("")
        lines.append("| Time (UTC) | Service | Level | Message | Trace / Note |")
        lines.append("| --- | --- | --- | --- | --- |")
        for item in report.key_evidence:
            ts = item.timestamp.strftime("%H:%M:%S") if item.timestamp else "—"
            msg = item.message.replace("|", "\\|")
            if len(msg) > 120:
                msg = msg[:117] + "..."
            meta = f"`{item.trace_id}`" if item.trace_id else item.note
            lines.append(f"| `{ts}` | `{item.service}` | `{item.level.value}` | {msg} | {meta} |")
        lines.append("")

    if report.remediation_steps:
        lines.append("## Prioritized Remediation & Runbook Steps")
        lines.append("")
        for prio in ("immediate", "short_term", "follow_up"):
            group = [s for s in report.remediation_steps if s.priority == prio]
            if not group:
                continue
            lines.append(f"### {_PRIORITY_LABELS[prio]}")
            lines.append("")
            for step in group:
                lines.append(f"- [ ] **{step.action}** *(Owner: {step.owner_hint})*")
                if step.command_or_check:
                    lines.append(f"  - Check/Command: `{step.command_or_check}`")
            lines.append("")

    lines.extend(
        [
            "## Stakeholder Update",
            "",
            f"> {report.stakeholder_update}",
            "",
        ]
    )
    return "\n".join(lines)


def render_terminal(report: TriageReport, console: Console | None = None) -> str:
    """Render a color-coded terminal report using Rich; returns the rendered string when no console is passed."""
    capture = console is None
    buf = StringIO() if capture else None
    out = console or Console(file=buf, force_terminal=True, width=104)

    sev_style = _SEVERITY_STYLES.get(report.severity, "bold white on blue")
    header = Text()
    header.append(f" {report.severity} ", style=sev_style)
    header.append(f"  {report.incident_title}", style="bold white")

    meta_line = (
        f"[bold]Engine:[/bold] {report.engine} ({report.model})   "
        f"[bold]Confidence:[/bold] {int(report.confidence * 100)}%   "
        f"[bold]Events:[/bold] {report.stats.total_events} "
        f"([red]{report.stats.critical_events} crit[/red], "
        f"[bright_red]{report.stats.error_events} err[/bright_red], "
        f"[yellow]{report.stats.warning_events} warn[/yellow])"
    )
    services_line = (
        "[bold]Affected Services:[/bold] "
        + (", ".join(f"[cyan]{s}[/cyan]" for s in report.affected_services) or "unknown")
    )

    out.print()
    out.print(
        Panel(
            f"{meta_line}\n{services_line}\n[dim]{report.severity_rationale}[/dim]",
            title=header,
            border_style="red" if report.severity == "P1" else "yellow" if report.severity == "P2" else "cyan",
        )
    )

    out.print(
        Panel(
            f"[bold]Probable Root Cause[/bold]\n{report.probable_root_cause}\n\n"
            f"[bold]Impact[/bold]\n{report.impact_summary}",
            title="Root-Cause Analysis",
            border_style="bright_blue",
        )
    )

    if report.key_evidence:
        ev_table = Table(title="Key Evidence", show_lines=False, expand=True)
        ev_table.add_column("Time", style="dim", width=10)
        ev_table.add_column("Service", style="cyan", width=18)
        ev_table.add_column("Level", width=9)
        ev_table.add_column("Message")
        for item in report.key_evidence[:6]:
            ts = item.timestamp.strftime("%H:%M:%S") if item.timestamp else "-"
            lvl_style = (
                "bold red"
                if item.level.value == "CRITICAL"
                else "red"
                if item.level.value == "ERROR"
                else "yellow"
                if item.level.value == "WARNING"
                else "green"
            )
            ev_table.add_row(
                ts,
                item.service,
                f"[{lvl_style}]{item.level.value}[/{lvl_style}]",
                item.message[:140],
            )
        out.print(ev_table)

    if report.remediation_steps:
        rem_table = Table(title="Prioritized Runbook Steps", show_lines=True, expand=True)
        rem_table.add_column("Priority", width=12, style="bold")
        rem_table.add_column("Action & Command / Check")
        rem_table.add_column("Owner", width=18, style="dim")
        for step in report.remediation_steps:
            prio_color = (
                "red" if step.priority == "immediate" else "yellow" if step.priority == "short_term" else "green"
            )
            body = step.action
            if step.command_or_check:
                body += f"\n[dim]$ {step.command_or_check}[/dim]"
            rem_table.add_row(f"[{prio_color}]{step.priority.upper()}[/{prio_color}]", body, step.owner_hint)
        out.print(rem_table)

    out.print(
        Panel(
            report.stakeholder_update,
            title="Stakeholder Update",
            border_style="green",
        )
    )
    return buf.getvalue() if buf is not None else ""
