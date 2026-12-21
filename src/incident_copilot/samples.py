"""Registry and loader for bundled synthetic incident log samples."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class SampleIncident:
    """Metadata for a bundled synthetic incident log file."""

    id: str
    filename: str
    title: str
    description: str
    format_label: str
    category: str


BUNDLED_SAMPLES: tuple[SampleIncident, ...] = (
    SampleIncident(
        id="api-gateway-502",
        filename="api_gateway_502_cascade.jsonl",
        title="API Gateway 502 Cascading Timeout",
        description=(
            "Structured JSON logs showing upstream payments-service latency spike "
            "triggering circuit breakers and 502/504 errors across checkout and API gateway."
        ),
        format_label="JSONL",
        category="Edge / Microservices",
    ),
    SampleIncident(
        id="postgres-pool",
        filename="postgres_pool_exhaustion.log",
        title="PostgreSQL Connection Pool Exhaustion",
        description=(
            "Syslog & plain-text application logs showing connection pool saturation "
            "caused by long-running analytical queries holding table locks."
        ),
        format_label="Syslog / Plaintext",
        category="Database",
    ),
    SampleIncident(
        id="node-volume-attach",
        filename="node_volume_attach_alerts.json",
        title="Compute Node Scheduling & Volume Attach Failure",
        description=(
            "Alertmanager webhook JSON payload capturing PersistentVolume attach failures, "
            "node pressure, and unschedulable stateful workloads."
        ),
        format_label="Alertmanager JSON",
        category="Compute / Storage",
    ),
)


def get_samples_dir() -> Path:
    """Locate the samples directory relative to the repository or working directory."""
    candidates = [
        Path(__file__).resolve().parents[2] / "samples",
        Path.cwd() / "samples",
    ]
    for path in candidates:
        if path.is_dir():
            return path
    return candidates[0]


def list_samples() -> list[dict[str, object]]:
    """Return metadata for all available bundled sample incidents."""
    samples_dir = get_samples_dir()
    items: list[dict[str, object]] = []
    for sample in BUNDLED_SAMPLES:
        file_path = samples_dir / sample.filename
        exists = file_path.is_file()
        line_count = 0
        size_bytes = 0
        if exists:
            raw = file_path.read_text(encoding="utf-8")
            line_count = len(raw.splitlines())
            size_bytes = len(raw.encode("utf-8"))
        items.append(
            {
                "id": sample.id,
                "filename": sample.filename,
                "title": sample.title,
                "description": sample.description,
                "format_label": sample.format_label,
                "category": sample.category,
                "available": exists,
                "line_count": line_count,
                "size_bytes": size_bytes,
            }
        )
    return items


def load_sample(sample_id: str) -> tuple[SampleIncident, str]:
    """Load a bundled sample incident by id or filename stem."""
    samples_dir = get_samples_dir()
    for sample in BUNDLED_SAMPLES:
        if sample_id in (sample.id, sample.filename, Path(sample.filename).stem):
            file_path = samples_dir / sample.filename
            if not file_path.is_file():
                raise FileNotFoundError(f"Sample file not found: {file_path}")
            return sample, file_path.read_text(encoding="utf-8")
    valid = ", ".join(s.id for s in BUNDLED_SAMPLES)
    raise KeyError(f"Unknown sample '{sample_id}'. Available samples: {valid}")
