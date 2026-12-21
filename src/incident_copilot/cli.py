"""Command-line interface for Cloud Incident & Log Triage Copilot."""

from __future__ import annotations

import sys
from pathlib import Path

import click
import uvicorn
from rich.console import Console
from rich.table import Table

from incident_copilot import __version__
from incident_copilot.parser import parse_logs, parse_path
from incident_copilot.renderer import render_json, render_markdown, render_terminal
from incident_copilot.samples import list_samples, load_sample
from incident_copilot.triage import LLMConfig, triage_bundle


def _emit_report(report, fmt: str, output: Path | None) -> None:
    if fmt == "json":
        rendered = render_json(report)
        if output:
            output.write_text(rendered, encoding="utf-8")
            click.echo(f"Wrote JSON report to {output}")
        else:
            click.echo(rendered)
    elif fmt == "markdown":
        rendered = render_markdown(report)
        if output:
            output.write_text(rendered, encoding="utf-8")
            click.echo(f"Wrote Markdown report to {output}")
        else:
            click.echo(rendered)
    else:
        if output:
            rendered = render_markdown(report)
            output.write_text(rendered, encoding="utf-8")
            click.echo(f"Wrote report to {output}")
        else:
            render_terminal(report, console=Console())


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(version=__version__, prog_name="incident-copilot")
def main() -> None:
    """Cloud Incident & Log Triage Copilot — AI-assisted SRE log analysis & root-cause triage."""


@main.command()
@click.argument("path", type=str)
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["terminal", "markdown", "json"], case_sensitive=False),
    default="terminal",
    show_default=True,
    help="Output format for the triage report.",
)
@click.option(
    "-o",
    "--output",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Optional file path to write the rendered report.",
)
@click.option(
    "--demo",
    is_flag=True,
    default=False,
    help="Force the offline heuristic triage engine even if OPENAI_API_KEY is set.",
)
@click.option(
    "--model",
    type=str,
    default=None,
    help="Override OPENAI_MODEL for LLM triage.",
)
@click.option(
    "--base-url",
    type=str,
    default=None,
    help="Override OPENAI_BASE_URL for OpenAI-compatible endpoints.",
)
def analyze(
    path: str,
    fmt: str,
    output: Path | None,
    demo: bool,
    model: str | None,
    base_url: str | None,
) -> None:
    """Analyze a log file, directory of logs, or stdin ('-') and generate a triage report."""
    if path == "-":
        raw = sys.stdin.read()
        bundle = parse_logs(raw, source_name="stdin")
    else:
        target = Path(path)
        if not target.exists():
            raise click.ClickException(f"Path not found: {target}")
        bundle = parse_path(target)

    if bundle.stats.total_events == 0:
        raise click.ClickException("No log events or alerts were found in the provided input.")

    config = LLMConfig.from_env(base_url=base_url, model=model)
    report = triage_bundle(bundle, use_demo=demo, llm_config=config)
    _emit_report(report, fmt.lower(), output)


@main.command()
@click.option(
    "--sample",
    type=str,
    default="api-gateway-502",
    show_default=True,
    help="Bundled sample incident ID to triage (or 'all' to run every sample).",
)
@click.option(
    "--list",
    "list_only",
    is_flag=True,
    default=False,
    help="List available bundled synthetic incident samples.",
)
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["terminal", "markdown", "json"], case_sensitive=False),
    default="terminal",
    show_default=True,
    help="Output format for the triage report.",
)
@click.option(
    "-o",
    "--output",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Optional file path to write the rendered report.",
)
def demo(sample: str, list_only: bool, fmt: str, output: Path | None) -> None:
    """Run offline demo triage against bundled synthetic cloud incident logs."""
    samples = list_samples()
    if list_only:
        table = Table(title="Bundled Sample Incidents")
        table.add_column("ID", style="cyan")
        table.add_column("Format", style="magenta")
        table.add_column("Title", style="bold")
        table.add_column("Lines", justify="right")
        for item in samples:
            table.add_row(
                str(item["id"]),
                str(item["format_label"]),
                str(item["title"]),
                str(item["line_count"]),
            )
        Console().print(table)
        return

    ids = [str(s["id"]) for s in samples] if sample.lower() == "all" else [sample]
    for sample_id in ids:
        try:
            meta, raw = load_sample(sample_id)
        except (KeyError, FileNotFoundError) as exc:
            raise click.ClickException(str(exc)) from exc
        bundle = parse_logs(raw, source_name=meta.filename)
        report = triage_bundle(bundle, use_demo=True)
        _emit_report(report, fmt.lower(), output)


@main.command()
@click.option("--host", default="127.0.0.1", show_default=True, help="Bind host.")
@click.option("--port", default=8000, show_default=True, type=int, help="Bind port.")
@click.option("--reload", is_flag=True, default=False, help="Enable auto-reload for development.")
def serve(host: str, port: int, reload: bool) -> None:
    """Start the local FastAPI web dashboard."""
    click.echo(f"Starting Cloud Incident & Log Triage Copilot at http://{host}:{port}")
    uvicorn.run(
        "incident_copilot.web:app",
        host=host,
        port=port,
        reload=reload,
    )


if __name__ == "__main__":
    main()
