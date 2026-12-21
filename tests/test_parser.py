"""Tests for log & alert ingestion, normalization, and anomaly clustering."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from incident_copilot.models import LogLevel
from incident_copilot.parser import normalize_signature, parse_logs, parse_path
from incident_copilot.samples import load_sample


def test_parse_jsonl_api_gateway_sample() -> None:
    _, raw = load_sample("api-gateway-502")
    bundle = parse_logs(raw, source_name="api_gateway_502_cascade.jsonl")

    assert bundle.stats.total_events == 20
    assert bundle.stats.detected_formats == ["json"]
    assert bundle.stats.critical_events == 2
    assert bundle.stats.error_events == 13
    assert set(bundle.stats.unique_services) == {
        "api-gateway",
        "checkout-service",
        "payments-service",
    }
    assert bundle.stats.burst_clusters >= 1
    assert len(bundle.stats.timeline) >= 1

    # Trace IDs should be extracted and preserved on entries
    traces = {e.trace_id for e in bundle.entries if e.trace_id}
    assert "tr-9f1a021" in traces
    assert "tr-9f1a025" in traces


def test_parse_syslog_postgres_sample() -> None:
    _, raw = load_sample("postgres-pool")
    bundle = parse_logs(raw, source_name="postgres_pool_exhaustion.log")

    assert bundle.stats.total_events == 18
    assert bundle.stats.detected_formats == ["syslog"]
    assert "postgresql" in bundle.stats.unique_services
    assert "order-api" in bundle.stats.unique_services
    assert "inventory-worker" in bundle.stats.unique_services
    assert bundle.stats.critical_events >= 2
    assert bundle.stats.error_events >= 10
    assert any(c.burst_detected for c in bundle.clusters)


def test_parse_alertmanager_sample() -> None:
    _, raw = load_sample("node-volume-attach")
    bundle = parse_logs(raw, source_name="node_volume_attach_alerts.json")

    assert bundle.stats.total_events == 6
    assert bundle.stats.detected_formats == ["alertmanager"]
    assert bundle.stats.critical_events == 4
    assert bundle.stats.error_events == 1
    assert bundle.stats.warning_events == 1
    assert "search-indexer" in bundle.stats.unique_services
    assert "analytics-pipeline" in bundle.stats.unique_services
    assert all(e.trace_id is not None for e in bundle.entries)


def test_parse_plaintext_iso_and_mixed_logs() -> None:
    content = "\n".join(
        [
            "2026-12-21T10:00:01Z [ERROR] [auth-service] trace_id=abc12345 JWT signature invalid for user 442",
            "2026-12-21T10:00:05Z [ERROR] [auth-service] trace_id=def67890 JWT signature invalid for user 991",
            "2026-12-21T10:00:09Z [ERROR] [auth-service] trace_id=ghi11223 JWT signature invalid for user 108",
            json.dumps(
                {
                    "timestamp": "2026-12-21T10:00:12Z",
                    "level": "warn",
                    "service": "edge-proxy",
                    "request_id": "req-998877",
                    "message": "Upstream returned 401 unauthorized",
                }
            ),
        ]
    )
    bundle = parse_logs(content, source_name="mixed.log")

    assert bundle.stats.total_events == 4
    assert set(bundle.stats.detected_formats) == {"json", "plaintext"}
    assert bundle.stats.error_events == 3
    assert bundle.stats.warning_events == 1
    # All 3 JWT errors should collapse into a single burst cluster
    top = bundle.clusters[0]
    assert top.count == 3
    assert top.severity == LogLevel.ERROR
    assert top.burst_detected is True
    assert len(top.trace_ids) == 3


def test_normalize_signature_masks_dynamic_tokens() -> None:
    msg_a = "Connection to 10.0.14.22:5432 failed after 3012ms for pod api-7d8f9c6b4-x9k2m trace_id=tr-111"
    msg_b = "Connection to 10.0.99.81:5432 failed after 450ms for pod api-1a2b3c4d5-z0q1w trace_id=tr-222"
    assert normalize_signature(msg_a) == normalize_signature(msg_b)


def test_empty_input_and_directory_parsing(tmp_path: Path) -> None:
    empty = parse_logs("   \n\n  ")
    assert empty.stats.total_events == 0
    assert empty.clusters == []

    (tmp_path / "a.log").write_text(
        "2026-12-21T12:00:00Z ERROR [svc-a] Disk write error on /dev/nvme0\n",
        encoding="utf-8",
    )
    (tmp_path / "b.jsonl").write_text(
        json.dumps(
            {
                "timestamp": "2026-12-21T12:00:05Z",
                "level": "ERROR",
                "service": "svc-b",
                "message": "Read timeout",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    bundle = parse_path(tmp_path)
    assert bundle.stats.total_events == 2
    assert set(bundle.stats.unique_services) == {"svc-a", "svc-b"}

    with pytest.raises(FileNotFoundError):
        parse_path(tmp_path / "nonexistent.log")
