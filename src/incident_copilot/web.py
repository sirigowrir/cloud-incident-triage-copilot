"""FastAPI web dashboard and REST API for Cloud Incident & Log Triage Copilot."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from incident_copilot import __version__
from incident_copilot.parser import parse_logs
from incident_copilot.renderer import render_markdown
from incident_copilot.samples import list_samples, load_sample
from incident_copilot.triage import LLMConfig, triage_bundle

STATIC_DIR = Path(__file__).resolve().parent / "static"

app = FastAPI(
    title="Cloud Incident & Log Triage Copilot",
    version=__version__,
    description="AI-assisted cloud log ingestion, anomaly clustering, and incident root-cause triage.",
)

if STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class AnalyzeRequest(BaseModel):
    """Payload for POST /api/analyze."""

    content: str = Field(..., min_length=1, description="Raw log or alert payload text.")
    source_name: str = Field(default="pasted-logs", description="Logical source label.")
    use_demo: bool = Field(
        default=False,
        description="Force the offline heuristic engine even if an LLM API key is configured.",
    )


@app.get("/", include_in_schema=False)
def serve_index() -> FileResponse:
    """Serve the single-page web dashboard."""
    index_path = STATIC_DIR / "index.html"
    if not index_path.is_file():
        raise HTTPException(status_code=404, detail="Dashboard frontend assets not found.")
    return FileResponse(index_path)


@app.get("/api/health")
def health() -> dict[str, Any]:
    """Return service health and active triage engine configuration."""
    config = LLMConfig.from_env()
    return {
        "status": "ok",
        "version": __version__,
        "llm_configured": config.is_configured,
        "model": config.model if config.is_configured else "offline-heuristic-v1",
        "base_url": config.base_url if config.is_configured else None,
    }


@app.get("/api/samples")
def get_samples() -> dict[str, Any]:
    """List bundled synthetic cloud incident samples."""
    return {"samples": list_samples()}


@app.get("/api/samples/{sample_id}")
def get_sample_detail(sample_id: str) -> dict[str, Any]:
    """Fetch raw log content and metadata for a single bundled sample."""
    try:
        meta, raw = load_sample(sample_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    return {
        "id": meta.id,
        "filename": meta.filename,
        "title": meta.title,
        "description": meta.description,
        "format_label": meta.format_label,
        "category": meta.category,
        "content": raw,
    }


def _analyze_raw(content: str, source_name: str, use_demo: bool) -> dict[str, Any]:
    bundle = parse_logs(content, source_name=source_name)
    if bundle.stats.total_events == 0:
        raise HTTPException(
            status_code=400,
            detail="No parseable log events or alerts were found in the submitted input.",
        )

    config = LLMConfig.from_env()
    try:
        report = triage_bundle(bundle, use_demo=use_demo, llm_config=config)
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"LLM triage request failed: {exc}. Try enabling Offline Demo mode.",
        ) from exc

    return {
        "report": report.model_dump(mode="json"),
        "markdown": render_markdown(report),
    }


@app.post("/api/analyze")
def analyze_logs(payload: AnalyzeRequest) -> dict[str, Any]:
    """Parse, cluster, and triage raw log or alert text."""
    return _analyze_raw(payload.content, payload.source_name, payload.use_demo)


@app.post("/api/analyze/upload")
async def analyze_upload(
    file: Annotated[UploadFile, File(...)],
    use_demo: Annotated[bool, Form()] = False,
) -> dict[str, Any]:
    """Parse, cluster, and triage an uploaded log or alert file."""
    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    if len(raw_bytes) > 5 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Uploaded file exceeds 5 MB limit.")
    content = raw_bytes.decode("utf-8", errors="replace")
    return _analyze_raw(content, file.filename or "uploaded-file", use_demo)
