"""Tests for the FastAPI web dashboard and REST API endpoints."""

from __future__ import annotations

from fastapi.testclient import TestClient

from incident_copilot.web import app

client = TestClient(app)


def test_root_serves_dashboard_html() -> None:
    res = client.get("/")
    assert res.status_code == 200
    assert "Cloud Incident &amp; Log Triage Copilot" in res.text


def test_health_endpoint() -> None:
    res = client.get("/api/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "ok"
    assert "llm_configured" in data
    assert "version" in data


def test_samples_list_and_detail() -> None:
    res = client.get("/api/samples")
    assert res.status_code == 200
    samples = res.json()["samples"]
    assert len(samples) == 3
    ids = {s["id"] for s in samples}
    assert ids == {"api-gateway-502", "postgres-pool", "node-volume-attach"}

    detail = client.get("/api/samples/node-volume-attach")
    assert detail.status_code == 200
    body = detail.json()
    assert body["id"] == "node-volume-attach"
    assert "KubePersistentVolumeAttachFailed" in body["content"]

    missing = client.get("/api/samples/unknown-id")
    assert missing.status_code == 404


def test_analyze_json_endpoint() -> None:
    sample_content = client.get("/api/samples/api-gateway-502").json()["content"]
    res = client.post(
        "/api/analyze",
        json={
            "content": sample_content,
            "source_name": "api_gateway_502_cascade.jsonl",
            "use_demo": True,
        },
    )
    assert res.status_code == 200
    data = res.json()
    assert data["report"]["severity"] in ("P1", "P2")
    assert data["report"]["engine"] == "heuristic"
    assert "## Probable Root Cause" in data["markdown"]


def test_analyze_upload_endpoint_and_validation() -> None:
    sample_content = client.get("/api/samples/postgres-pool").json()["content"]
    res = client.post(
        "/api/analyze/upload",
        files={"file": ("postgres.log", sample_content.encode("utf-8"), "text/plain")},
        data={"use_demo": "true"},
    )
    assert res.status_code == 200
    data = res.json()
    assert "PostgreSQL" in data["report"]["incident_title"]

    empty_res = client.post(
        "/api/analyze",
        json={"content": "   \n  ", "use_demo": True},
    )
    assert empty_res.status_code == 400
