"""Tests for the incident-copilot Click CLI."""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from incident_copilot.cli import main


def test_cli_demo_list_and_sample() -> None:
    runner = CliRunner()

    res_list = runner.invoke(main, ["demo", "--list"])
    assert res_list.exit_code == 0
    assert "api-gateway-502" in res_list.output
    assert "postgres-pool" in res_list.output
    assert "node-volume-attach" in res_list.output

    res_json = runner.invoke(main, ["demo", "--sample", "postgres-pool", "--format", "json"])
    assert res_json.exit_code == 0
    payload = json.loads(res_json.output)
    assert payload["engine"] == "heuristic"
    assert "PostgreSQL" in payload["incident_title"]


def test_cli_analyze_file_markdown_and_output(tmp_path: Path) -> None:
    runner = CliRunner()
    out_file = tmp_path / "report.md"

    res = runner.invoke(
        main,
        [
            "analyze",
            "samples/api_gateway_502_cascade.jsonl",
            "--demo",
            "--format",
            "markdown",
            "--output",
            str(out_file),
        ],
    )
    assert res.exit_code == 0
    assert out_file.is_file()
    content = out_file.read_text(encoding="utf-8")
    assert "## Probable Root Cause" in content
    assert "## Stakeholder Update" in content


def test_cli_analyze_stdin_and_missing_path() -> None:
    runner = CliRunner()

    res_stdin = runner.invoke(
        main,
        ["analyze", "-", "--demo", "--format", "json"],
        input='{"timestamp":"2026-12-21T10:00:00Z","level":"ERROR","service":"edge","message":"502 Bad Gateway"}\n',
    )
    assert res_stdin.exit_code == 0
    parsed = json.loads(res_stdin.output)
    assert parsed["source_name"] == "stdin"
    assert parsed["stats"]["error_events"] == 1

    res_missing = runner.invoke(main, ["analyze", "does-not-exist.log"])
    assert res_missing.exit_code != 0
    assert "Path not found" in res_missing.output
