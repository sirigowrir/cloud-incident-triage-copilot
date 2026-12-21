"""Shared data models for log ingestion, clustering, and incident triage."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


class LogLevel(str, Enum):
    """Normalized log severity levels."""

    CRITICAL = "CRITICAL"
    ERROR = "ERROR"
    WARNING = "WARNING"
    INFO = "INFO"
    DEBUG = "DEBUG"
    UNKNOWN = "UNKNOWN"

    @property
    def rank(self) -> int:
        return {
            LogLevel.CRITICAL: 50,
            LogLevel.ERROR: 40,
            LogLevel.WARNING: 30,
            LogLevel.INFO: 20,
            LogLevel.DEBUG: 10,
            LogLevel.UNKNOWN: 0,
        }[self]


class LogEntry(BaseModel):
    """A single normalized log event or alert."""

    timestamp: datetime | None = None
    level: LogLevel = LogLevel.UNKNOWN
    service: str = "unknown"
    message: str
    trace_id: str | None = None
    source_format: Literal["json", "alertmanager", "syslog", "plaintext"] = "plaintext"
    line_number: int = 1
    raw: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


class TimelineBucket(BaseModel):
    """Aggregated event counts over a time slice."""

    start: datetime
    end: datetime
    total: int = 0
    errors: int = 0
    warnings: int = 0
    info: int = 0


class IncidentCluster(BaseModel):
    """A group of correlated log events sharing a normalized error/event signature."""

    cluster_id: str
    signature: str
    severity: LogLevel
    services: list[str] = Field(default_factory=list)
    count: int
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    duration_seconds: float = 0.0
    burst_detected: bool = False
    peak_rate_per_minute: float = 0.0
    trace_ids: list[str] = Field(default_factory=list)
    sample_entries: list[LogEntry] = Field(default_factory=list)


class LogStats(BaseModel):
    """High-level summary metrics for an ingested log dataset."""

    total_events: int = 0
    critical_events: int = 0
    error_events: int = 0
    warning_events: int = 0
    info_events: int = 0
    unique_services: list[str] = Field(default_factory=list)
    detected_formats: list[str] = Field(default_factory=list)
    time_start: datetime | None = None
    time_end: datetime | None = None
    duration_seconds: float = 0.0
    burst_clusters: int = 0
    timeline: list[TimelineBucket] = Field(default_factory=list)


class ParsedLogBundle(BaseModel):
    """Output of the ingestion, normalization, and clustering pipeline."""

    source_name: str = "input"
    entries: list[LogEntry] = Field(default_factory=list)
    clusters: list[IncidentCluster] = Field(default_factory=list)
    stats: LogStats = Field(default_factory=LogStats)


class EvidenceItem(BaseModel):
    """A key log line or alert supporting the root-cause analysis."""

    timestamp: datetime | None = None
    service: str
    level: LogLevel
    message: str
    line_number: int | None = None
    trace_id: str | None = None
    note: str = ""


class RemediationStep(BaseModel):
    """A prioritized action item in the incident runbook."""

    priority: Literal["immediate", "short_term", "follow_up"]
    action: str
    command_or_check: str | None = None
    owner_hint: str = "On-Call SRE"


class TriageReport(BaseModel):
    """Structured incident triage and root-cause analysis report."""

    incident_title: str
    severity: Literal["P1", "P2", "P3", "P4"]
    severity_rationale: str
    confidence: float = Field(ge=0.0, le=1.0)
    engine: Literal["llm", "heuristic"]
    model: str | None = None
    source_name: str = "input"
    probable_root_cause: str
    contributing_factors: list[str] = Field(default_factory=list)
    affected_services: list[str] = Field(default_factory=list)
    impact_summary: str
    key_evidence: list[EvidenceItem] = Field(default_factory=list)
    remediation_steps: list[RemediationStep] = Field(default_factory=list)
    stakeholder_update: str
    clusters: list[IncidentCluster] = Field(default_factory=list)
    stats: LogStats = Field(default_factory=LogStats)
