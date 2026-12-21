"""Tests for offline heuristic triage and OpenAI-compatible LLM triage engine."""

from __future__ import annotations

import json

import httpx
import pytest

from incident_copilot.parser import parse_logs
from incident_copilot.samples import load_sample
from incident_copilot.triage import LLMConfig, triage_bundle


@pytest.mark.parametrize(
    ("sample_id", "expected_title_fragment", "expected_severities"),
    [
        ("api-gateway-502", "502/504", {"P1", "P2"}),
        ("postgres-pool", "PostgreSQL Connection Pool", {"P1", "P2"}),
        ("node-volume-attach", "PersistentVolume Attach", {"P1", "P2"}),
    ],
)
def test_offline_heuristic_triage_on_bundled_samples(
    sample_id: str,
    expected_title_fragment: str,
    expected_severities: set[str],
) -> None:
    meta, raw = load_sample(sample_id)
    bundle = parse_logs(raw, source_name=meta.filename)
    report = triage_bundle(bundle, use_demo=True)

    assert report.engine == "heuristic"
    assert report.severity in expected_severities
    assert expected_title_fragment.lower() in report.incident_title.lower()
    assert len(report.affected_services) >= 2
    assert len(report.key_evidence) >= 3
    assert len(report.remediation_steps) >= 3
    assert any(step.priority == "immediate" for step in report.remediation_steps)
    assert report.stakeholder_update.startswith(f"[{report.severity}]")


def test_offline_heuristic_generic_fallback() -> None:
    raw = "\n".join(
        [
            "2026-12-21T08:00:01Z INFO [billing-cron] Starting daily invoice batch",
            "2026-12-21T08:00:02Z WARNING [billing-cron] Retrying webhook delivery to partner endpoint",
            "2026-12-21T08:00:05Z INFO [billing-cron] Batch completed with 1 warning",
        ]
    )
    bundle = parse_logs(raw, source_name="billing.log")
    report = triage_bundle(bundle, use_demo=True)

    assert report.engine == "heuristic"
    assert report.severity in ("P3", "P4")
    assert "billing-cron" in report.affected_services
    assert report.probable_root_cause
    assert report.remediation_steps


def test_llm_triage_with_mock_openai_compatible_endpoint() -> None:
    _, raw = load_sample("api-gateway-502")
    bundle = parse_logs(raw, source_name="api_gateway_502_cascade.jsonl")

    llm_payload = {
        "incident_title": "Cascading 502/504 Timeout from payments-service",
        "severity": "P1",
        "severity_rationale": "Edge 5xx rate crossed 48% with open circuit breaker.",
        "confidence": 0.93,
        "probable_root_cause": "payment-processor-eu latency spike caused payments-service timeouts and gateway 502/504 errors.",
        "contributing_factors": ["Aggressive retries amplified load", "Circuit breaker tripped open"],
        "affected_services": ["api-gateway", "checkout-service", "payments-service"],
        "impact_summary": "Checkout requests failed with HTTP 502/504.",
        "key_evidence": [
            {
                "timestamp": "2026-12-21T14:19:18.301Z",
                "service": "checkout-service",
                "level": "CRITICAL",
                "message": "Circuit breaker OPEN for payments-service",
                "line_number": 12,
                "trace_id": "tr-9f1a029",
                "note": "Circuit breaker tripped",
            }
        ],
        "remediation_steps": [
            {
                "priority": "immediate",
                "action": "Inspect payments-service upstream latency and error metrics.",
                "command_or_check": "kubectl logs -l app=payments-service --tail=100",
                "owner_hint": "Payments SRE",
            }
        ],
        "stakeholder_update": "[P1] Checkout requests are failing due to upstream payment timeouts; mitigation is underway.",
    }

    captured_request: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured_request["url"] = str(request.url)
        captured_request["auth"] = request.headers.get("Authorization")
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            # Verify markdown code fences are also handled cleanly
                            "content": f"```json\n{json.dumps(llm_payload)}\n```"
                        }
                    }
                ]
            },
        )

    transport = httpx.MockTransport(handler)
    config = LLMConfig(
        api_key="test-key-123",
        base_url="https://llm.example.internal/v1",
        model="custom-ops-model",
    )
    with httpx.Client(transport=transport) as client:
        report = triage_bundle(bundle, llm_config=config, http_client=client)

    assert captured_request["url"] == "https://llm.example.internal/v1/chat/completions"
    assert captured_request["auth"] == "Bearer test-key-123"
    assert report.engine == "llm"
    assert report.model == "custom-ops-model"
    assert report.severity == "P1"
    assert report.incident_title == llm_payload["incident_title"]
    assert len(report.clusters) > 0


def test_llm_triage_fallback_on_error() -> None:
    _, raw = load_sample("postgres-pool")
    bundle = parse_logs(raw, source_name="postgres.log")

    def failing_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": "upstream unavailable"})

    config = LLMConfig(api_key="test-key", base_url="https://llm.example.internal/v1", model="gpt-4o-mini")
    with httpx.Client(transport=httpx.MockTransport(failing_handler)) as client:
        report = triage_bundle(bundle, llm_config=config, http_client=client, fallback_on_error=True)

    assert report.engine == "heuristic"
    assert report.severity in ("P1", "P2")
