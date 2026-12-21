"""Tests for Markdown, JSON, and Rich terminal report renderers."""

from __future__ import annotations

import json

from incident_copilot.parser import parse_logs
from incident_copilot.renderer import render_json, render_markdown, render_terminal
from incident_copilot.samples import load_sample
from incident_copilot.triage import triage_bundle


def test_render_markdown_json_and_terminal() -> None:
    meta, raw = load_sample("api-gateway-502")
    bundle = parse_logs(raw, source_name=meta.filename)
    report = triage_bundle(bundle, use_demo=True)

    md = render_markdown(report)
    assert f"# [{report.severity}] {report.incident_title}" in md
    assert "## Probable Root Cause" in md
    assert "## Prioritized Remediation & Runbook Steps" in md
    assert "- [ ]" in md
    assert "## Stakeholder Update" in md

    js = render_json(report)
    parsed = json.loads(js)
    assert parsed["severity"] == report.severity
    assert parsed["incident_title"] == report.incident_title
    assert parsed["engine"] == "heuristic"

    term = render_terminal(report)
    assert report.severity in term
    assert "Root-Cause Analysis" in term
    assert "Stakeholder Update" in term
