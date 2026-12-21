"""Log & alert ingestion, normalization, and anomaly clustering pipeline."""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from incident_copilot.models import (
    IncidentCluster,
    LogEntry,
    LogLevel,
    LogStats,
    ParsedLogBundle,
    TimelineBucket,
)

# Timestamp patterns for plain-text and syslog formats
_ISO_TS_RE = re.compile(
    r"(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})?)"
)
_SYSLOG_RE = re.compile(
    r"^(?P<month>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>[\w.\-]+)\s+"
    r"(?P<service>[\w.\-/]+?)(?:\[(?P<pid>\d+)\])?:\s*(?P<rest>.*)$"
)
_ISO_LINE_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"\s+(?:\[?(?P<level>CRITICAL|FATAL|ALERT|EMERG|PANIC|ERROR|ERR|WARN|WARNING|INFO|NOTICE|DEBUG|TRACE)\]?)?"
    r"(?:\s+(?:\[(?P<bracket_svc>[\w.\-/:]+)\]|(?P<colon_svc>[\w.\-]+):))?"
    r"\s*(?P<rest>.*)$",
    re.IGNORECASE,
)

_LEVEL_TOKEN_RE = re.compile(
    r"\b(?P<level>CRITICAL|FATAL|EMERG|PANIC|ERROR|ERR|WARNING|WARN|INFO|DEBUG|TRACE)\b",
    re.IGNORECASE,
)
_TRACE_RE = re.compile(
    r"\b(?:trace[_-]?id|request[_-]?id|req[_-]?id|correlation[_-]?id|x-request-id)"
    r"[=:\s]+[\"']?(?P<id>[A-Za-z0-9._\-]{6,64})[\"']?",
    re.IGNORECASE,
)
_KV_RE = re.compile(r"\b(?P<key>[a-zA-Z_][\w.\-]*)=(?P<val>\"[^\"]*\"|'[^']*'|[^\s,]+)")
_HTTP_STATUS_RE = re.compile(r"\b(?:status(?:_code)?[=:\s]+|HTTP/\d\.\d\"\s+)(?P<code>[45]\d{2})\b")

# Normalization patterns for clustering
_UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b")
_POD_SUFFIX_RE = re.compile(r"(?<=[a-z0-9])-[0-9a-f]{8,10}-[a-z0-9]{5}\b")
_HEX_ID_RE = re.compile(r"\b(?:0x)?[0-9a-f]{12,}\b", re.IGNORECASE)
_DURATION_RE = re.compile(r"\b\d+(?:\.\d+)?\s*(?:ms|us|ns|s|sec|seconds|m|min)\b", re.IGNORECASE)
_TRACE_INLINE_RE = re.compile(
    r"\b(?:trace[_-]?id|request[_-]?id|req[_-]?id|correlation[_-]?id)=[^\s,;]+",
    re.IGNORECASE,
)
_PID_NUM_RE = re.compile(r"\b\d+(?:\.\d+)?\b")

_LEVEL_MAP: dict[str, LogLevel] = {
    "critical": LogLevel.CRITICAL,
    "crit": LogLevel.CRITICAL,
    "fatal": LogLevel.CRITICAL,
    "emerg": LogLevel.CRITICAL,
    "emergency": LogLevel.CRITICAL,
    "panic": LogLevel.CRITICAL,
    "alert": LogLevel.CRITICAL,
    "p1": LogLevel.CRITICAL,
    "error": LogLevel.ERROR,
    "err": LogLevel.ERROR,
    "page": LogLevel.ERROR,
    "high": LogLevel.ERROR,
    "warning": LogLevel.WARNING,
    "warn": LogLevel.WARNING,
    "medium": LogLevel.WARNING,
    "info": LogLevel.INFO,
    "notice": LogLevel.INFO,
    "low": LogLevel.INFO,
    "debug": LogLevel.DEBUG,
    "trace": LogLevel.DEBUG,
}


def normalize_level(raw: Any, message: str = "", status_code: int | None = None) -> LogLevel:
    """Normalize arbitrary severity strings into a canonical LogLevel."""
    if isinstance(raw, str) and raw.strip():
        key = raw.strip().lower()
        if key in _LEVEL_MAP:
            return _LEVEL_MAP[key]
    if isinstance(raw, (int, float)):
        # Syslog / Bunyan numeric levels
        if raw >= 60:
            return LogLevel.CRITICAL
        if raw >= 50:
            return LogLevel.ERROR
        if raw >= 40:
            return LogLevel.WARNING
        if raw >= 30:
            return LogLevel.INFO
        if raw >= 10:
            return LogLevel.DEBUG

    if status_code is not None:
        if status_code >= 500:
            return LogLevel.ERROR
        if status_code >= 400:
            return LogLevel.WARNING

    if message:
        match = _LEVEL_TOKEN_RE.search(message)
        if match:
            return _LEVEL_MAP.get(match.group("level").lower(), LogLevel.UNKNOWN)
        lowered = message.lower()
        if any(tok in lowered for tok in ("fatal", "panic", "oomkilled", "out of memory")):
            return LogLevel.CRITICAL
        if any(
            tok in lowered
            for tok in ("error", "exception", "failed", "timeout", "timed out", "refused", "502", "503", "504")
        ):
            return LogLevel.ERROR
        if any(tok in lowered for tok in ("warn", "retry", "degraded", "slow", "throttl")):
            return LogLevel.WARNING

    return LogLevel.UNKNOWN


def parse_timestamp(value: Any, default_year: int | None = None) -> datetime | None:
    """Parse ISO-8601, epoch timestamps, or syslog timestamps into UTC datetime."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        # Handle milliseconds vs seconds
        ts = float(value)
        if ts > 1e12:
            ts /= 1000.0
        try:
            return datetime.fromtimestamp(ts, tz=timezone.utc)
        except (OSError, OverflowError, ValueError):
            return None

    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or text.startswith("0001-01-01"):
        return None

    # Normalize trailing Z and comma decimals
    cleaned = text.replace(",", ".")
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        pass

    # Fallback syslog month-day-time
    year = default_year or datetime.now(tz=timezone.utc).year
    for fmt in ("%b %d %H:%M:%S", "%Y/%m/%d %H:%M:%S"):
        try:
            dt = datetime.strptime(text, fmt)
            if fmt.startswith("%b"):
                dt = dt.replace(year=year)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _is_alertmanager_alert(obj: Any) -> bool:
    return isinstance(obj, dict) and (
        ("labels" in obj and isinstance(obj["labels"], dict))
        and ("annotations" in obj or "startsAt" in obj or "status" in obj)
    )


def _extract_nested(obj: dict[str, Any], *paths: str) -> Any:
    for path in paths:
        cur: Any = obj
        for part in path.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                cur = None
                break
        if cur is not None and cur != "":
            return cur
    return None


def _parse_alertmanager_alert(alert: dict[str, Any], index: int) -> LogEntry:
    labels = alert.get("labels") or {}
    annotations = alert.get("annotations") or {}
    status = str(alert.get("status") or "firing").lower()

    alertname = str(labels.get("alertname") or "Alert")
    service = str(
        labels.get("service")
        or labels.get("job")
        or labels.get("deployment")
        or labels.get("pod")
        or labels.get("node")
        or labels.get("instance")
        or labels.get("namespace")
        or "alertmanager"
    )
    summary = str(annotations.get("summary") or annotations.get("message") or "")
    description = str(annotations.get("description") or "")
    parts = [f"[{alertname}]"]
    if summary:
        parts.append(summary)
    if description and description != summary:
        parts.append(description)
    message = " - ".join(parts)

    raw_sev = labels.get("severity")
    if status == "resolved":
        level = LogLevel.INFO
    else:
        level = normalize_level(raw_sev, message=message)
        if level == LogLevel.UNKNOWN:
            level = LogLevel.ERROR

    ts = parse_timestamp(alert.get("startsAt") or alert.get("activeAt") or alert.get("timestamp"))
    fingerprint = alert.get("fingerprint")
    metadata: dict[str, Any] = {
        "alertname": alertname,
        "alert_status": status,
        **{f"label.{k}": v for k, v in labels.items()},
    }
    if alert.get("endsAt") and not str(alert["endsAt"]).startswith("0001-01-01"):
        metadata["ends_at"] = alert["endsAt"]

    return LogEntry(
        timestamp=ts,
        level=level,
        service=service,
        message=message,
        trace_id=str(fingerprint) if fingerprint else None,
        source_format="alertmanager",
        line_number=index,
        raw=json.dumps(alert, sort_keys=True),
        metadata=metadata,
    )


def _parse_json_log_object(obj: dict[str, Any], line_number: int, raw: str) -> LogEntry:
    ts = parse_timestamp(
        _extract_nested(obj, "timestamp", "ts", "time", "@timestamp", "datetime", "logged_at")
    )
    service = str(
        _extract_nested(
            obj,
            "service",
            "service_name",
            "component",
            "app",
            "logger",
            "source",
            "kubernetes.container_name",
            "host",
        )
        or "unknown"
    )
    message = str(
        _extract_nested(obj, "message", "msg", "error", "err", "event", "summary", "detail") or ""
    )
    error_detail = _extract_nested(obj, "error", "err", "exception", "reason")
    if error_detail and str(error_detail) not in message:
        message = f"{message} ({error_detail})" if message else str(error_detail)
    if not message:
        message = json.dumps(obj, sort_keys=True)

    status_raw = _extract_nested(obj, "status_code", "status", "http.status_code", "code")
    status_code = int(status_raw) if isinstance(status_raw, int) and 100 <= status_raw <= 599 else None

    raw_level = _extract_nested(obj, "level", "severity", "lvl", "log.level", "priority")
    level = normalize_level(raw_level, message=message, status_code=status_code)

    trace_id = _extract_nested(
        obj,
        "trace_id",
        "traceId",
        "request_id",
        "requestId",
        "req_id",
        "correlation_id",
        "x_request_id",
        "span_id",
    )
    if trace_id is None:
        m = _TRACE_RE.search(message)
        if m:
            trace_id = m.group("id")

    skip_keys = {
        "timestamp",
        "ts",
        "time",
        "@timestamp",
        "level",
        "severity",
        "lvl",
        "service",
        "service_name",
        "component",
        "message",
        "msg",
        "trace_id",
        "traceId",
        "request_id",
        "requestId",
    }
    metadata = {k: v for k, v in obj.items() if k not in skip_keys and not isinstance(v, (dict, list))}
    if status_code is not None:
        metadata["status_code"] = status_code

    return LogEntry(
        timestamp=ts,
        level=level,
        service=service,
        message=message.strip(),
        trace_id=str(trace_id) if trace_id is not None else None,
        source_format="json",
        line_number=line_number,
        raw=raw,
        metadata=metadata,
    )


def _parse_text_line(line: str, line_number: int) -> LogEntry:
    # 1. Try Syslog RFC 3164 format
    syslog_match = _SYSLOG_RE.match(line)
    if syslog_match:
        ts_str = f"{syslog_match.group('month')} {syslog_match.group('day')} {syslog_match.group('time')}"
        ts = parse_timestamp(ts_str)
        service = syslog_match.group("service").strip()
        rest = syslog_match.group("rest").strip()
        host = syslog_match.group("host")
        metadata: dict[str, Any] = {"host": host}
        if syslog_match.group("pid"):
            metadata["pid"] = syslog_match.group("pid")

        kv = {m.group("key"): m.group("val").strip("\"'") for m in _KV_RE.finditer(rest)}
        trace_id = (
            kv.get("trace_id")
            or kv.get("request_id")
            or kv.get("req_id")
            or kv.get("correlation_id")
        )
        if not trace_id:
            tm = _TRACE_RE.search(rest)
            trace_id = tm.group("id") if tm else None

        status_code = None
        sm = _HTTP_STATUS_RE.search(rest)
        if sm:
            status_code = int(sm.group("code"))
            metadata["status_code"] = status_code

        level = normalize_level(kv.get("level"), message=rest, status_code=status_code)
        return LogEntry(
            timestamp=ts,
            level=level,
            service=kv.get("service", service),
            message=rest,
            trace_id=trace_id,
            source_format="syslog",
            line_number=line_number,
            raw=line,
            metadata=metadata,
        )

    # 2. Try ISO-timestamped plain-text service log
    iso_match = _ISO_LINE_RE.match(line)
    if iso_match:
        ts = parse_timestamp(iso_match.group("ts"))
        rest = iso_match.group("rest").strip()
        kv = {m.group("key"): m.group("val").strip("\"'") for m in _KV_RE.finditer(rest)}
        service = (
            iso_match.group("bracket_svc")
            or iso_match.group("colon_svc")
            or kv.get("service")
            or kv.get("component")
            or "unknown"
        )
        # Avoid capturing key=value or level as service
        if service.upper() in ("ERROR", "WARN", "WARNING", "INFO", "DEBUG", "CRITICAL"):
            service = kv.get("service") or "unknown"

        trace_id = (
            kv.get("trace_id")
            or kv.get("request_id")
            or kv.get("req_id")
            or kv.get("correlation_id")
        )
        if not trace_id:
            tm = _TRACE_RE.search(rest)
            trace_id = tm.group("id") if tm else None

        status_code = None
        sm = _HTTP_STATUS_RE.search(rest)
        if sm:
            status_code = int(sm.group("code"))

        level = normalize_level(
            iso_match.group("level") or kv.get("level"),
            message=rest,
            status_code=status_code,
        )
        metadata = {}
        if status_code is not None:
            metadata["status_code"] = status_code
        for k in ("host", "node", "pod", "db", "pool", "upstream", "latency_ms"):
            if k in kv:
                metadata[k] = kv[k]

        return LogEntry(
            timestamp=ts,
            level=level,
            service=service,
            message=rest,
            trace_id=trace_id,
            source_format="plaintext",
            line_number=line_number,
            raw=line,
            metadata=metadata,
        )

    # 3. Fallback unstructured plain text
    ts_match = _ISO_TS_RE.search(line)
    ts = parse_timestamp(ts_match.group("ts")) if ts_match else None
    kv = {m.group("key"): m.group("val").strip("\"'") for m in _KV_RE.finditer(line)}
    tm = _TRACE_RE.search(line)
    trace_id = tm.group("id") if tm else kv.get("trace_id") or kv.get("request_id")
    sm = _HTTP_STATUS_RE.search(line)
    status_code = int(sm.group("code")) if sm else None
    level = normalize_level(kv.get("level"), message=line, status_code=status_code)
    service = kv.get("service") or kv.get("component") or "unknown"

    return LogEntry(
        timestamp=ts,
        level=level,
        service=service,
        message=line.strip(),
        trace_id=trace_id,
        source_format="plaintext",
        line_number=line_number,
        raw=line,
        metadata={"status_code": status_code} if status_code is not None else {},
    )


def normalize_signature(message: str) -> str:
    """Reduce a log message to a stable, parameterized template for clustering."""
    sig = _TRACE_INLINE_RE.sub("", message)
    sig = _UUID_RE.sub("<UUID>", sig)
    sig = _IPV4_RE.sub("<IP>", sig)
    sig = _POD_SUFFIX_RE.sub("-<POD>", sig)
    sig = _HEX_ID_RE.sub("<HEX>", sig)
    sig = _DURATION_RE.sub("<DURATION>", sig)
    sig = _PID_NUM_RE.sub("<N>", sig)
    sig = re.sub(r"\s+", " ", sig).strip(" -|:")
    return sig[:180] if len(sig) > 180 else sig


def _compute_peak_rate_per_minute(timestamps: list[datetime]) -> float:
    """Compute the maximum event count inside any 60-second sliding window."""
    if not timestamps:
        return 0.0
    ordered = sorted(timestamps)
    max_in_window = 1
    left = 0
    for right, ts in enumerate(ordered):
        while (ts - ordered[left]).total_seconds() > 60.0:
            left += 1
        window_count = right - left + 1
        if window_count > max_in_window:
            max_in_window = window_count
    return float(max_in_window)


def cluster_entries(entries: list[LogEntry]) -> list[IncidentCluster]:
    """Group correlated log entries into normalized incident clusters with burst detection."""
    groups: dict[tuple[str, str], list[LogEntry]] = defaultdict(list)

    for entry in entries:
        sig = normalize_signature(entry.message)
        sev_bucket = (
            "error"
            if entry.level in (LogLevel.CRITICAL, LogLevel.ERROR)
            else "warning"
            if entry.level == LogLevel.WARNING
            else "info"
        )
        groups[(sig, sev_bucket)].append(entry)

    clusters: list[IncidentCluster] = []
    for (sig, _bucket), items in groups.items():
        highest_level = max(items, key=lambda e: e.level.rank).level
        services = sorted({e.service for e in items if e.service and e.service != "unknown"})
        if not services:
            services = ["unknown"]

        timestamps = sorted(e.timestamp for e in items if e.timestamp is not None)
        first_seen = timestamps[0] if timestamps else None
        last_seen = timestamps[-1] if timestamps else None
        duration = (
            max(0.0, (last_seen - first_seen).total_seconds())
            if first_seen and last_seen
            else 0.0
        )
        peak_rate = _compute_peak_rate_per_minute(timestamps)

        # Detect anomalous bursts: repeated high-severity events in a tight window or critical alerts
        is_high_sev = highest_level in (LogLevel.CRITICAL, LogLevel.ERROR, LogLevel.WARNING)
        burst_detected = bool(
            is_high_sev
            and (
                peak_rate >= 3.0
                or (len(items) >= 3 and duration <= 180.0)
                or (highest_level == LogLevel.CRITICAL and len(items) >= 2)
            )
        )

        trace_ids: list[str] = []
        seen_traces: set[str] = set()
        for e in items:
            if e.trace_id and e.trace_id not in seen_traces:
                seen_traces.add(e.trace_id)
                trace_ids.append(e.trace_id)
                if len(trace_ids) >= 8:
                    break

        cluster_hash = hashlib.sha1(f"{sig}|{highest_level.value}".encode()).hexdigest()[:8]
        clusters.append(
            IncidentCluster(
                cluster_id=f"cls-{cluster_hash}",
                signature=sig,
                severity=highest_level,
                services=services,
                count=len(items),
                first_seen=first_seen,
                last_seen=last_seen,
                duration_seconds=round(duration, 2),
                burst_detected=burst_detected,
                peak_rate_per_minute=round(peak_rate, 2),
                trace_ids=trace_ids,
                sample_entries=items[:3],
            )
        )

    clusters.sort(
        key=lambda c: (c.severity.rank, int(c.burst_detected), c.count, c.peak_rate_per_minute),
        reverse=True,
    )
    return clusters


def _build_timeline(entries: list[LogEntry], max_buckets: int = 16) -> list[TimelineBucket]:
    timestamps = [e.timestamp for e in entries if e.timestamp is not None]
    if not timestamps:
        return []

    t_min = min(timestamps)
    t_max = max(timestamps)
    span = max(10.0, (t_max - t_min).total_seconds())
    bucket_count = min(max_buckets, max(1, int(span // 10) + 1))
    if span > 60:
        bucket_count = min(max_buckets, max(6, bucket_count))
    bucket_width = span / bucket_count

    buckets = [
        TimelineBucket(
            start=t_min + timedelta(seconds=i * bucket_width),
            end=t_min + timedelta(seconds=(i + 1) * bucket_width),
        )
        for i in range(bucket_count)
    ]

    for entry in entries:
        if entry.timestamp is None:
            continue
        offset = (entry.timestamp - t_min).total_seconds()
        idx = min(bucket_count - 1, max(0, int(offset / bucket_width)))
        b = buckets[idx]
        b.total += 1
        if entry.level in (LogLevel.CRITICAL, LogLevel.ERROR):
            b.errors += 1
        elif entry.level == LogLevel.WARNING:
            b.warnings += 1
        else:
            b.info += 1

    return buckets


def parse_logs(content: str, source_name: str = "input") -> ParsedLogBundle:
    """Ingest raw log/alert text, normalize entries, and cluster correlated anomalies."""
    stripped = content.strip()
    if not stripped:
        return ParsedLogBundle(source_name=source_name)

    entries: list[LogEntry] = []

    # Try full-document JSON first (Alertmanager payload or JSON array of logs)
    parsed_whole_json = False
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            doc = json.loads(stripped)
            if isinstance(doc, dict) and isinstance(doc.get("alerts"), list):
                for idx, alert in enumerate(doc["alerts"], start=1):
                    if isinstance(alert, dict):
                        entries.append(_parse_alertmanager_alert(alert, idx))
                parsed_whole_json = True
            elif isinstance(doc, dict) and _is_alertmanager_alert(doc):
                entries.append(_parse_alertmanager_alert(doc, 1))
                parsed_whole_json = True
            elif isinstance(doc, list):
                for idx, item in enumerate(doc, start=1):
                    if _is_alertmanager_alert(item):
                        entries.append(_parse_alertmanager_alert(item, idx))
                    elif isinstance(item, dict):
                        entries.append(_parse_json_log_object(item, idx, json.dumps(item)))
                    else:
                        entries.append(_parse_text_line(str(item), idx))
                parsed_whole_json = True
            elif isinstance(doc, dict):
                entries.append(_parse_json_log_object(doc, 1, stripped))
                parsed_whole_json = True
        except json.JSONDecodeError:
            parsed_whole_json = False

    # Otherwise parse line-by-line (JSONL, syslog, plain-text, or mixed)
    if not parsed_whole_json:
        for line_num, raw_line in enumerate(content.splitlines(), start=1):
            line = raw_line.strip()
            if not line:
                continue
            if line.startswith("{") and line.endswith("}"):
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        if _is_alertmanager_alert(obj):
                            entries.append(_parse_alertmanager_alert(obj, line_num))
                        else:
                            entries.append(_parse_json_log_object(obj, line_num, line))
                        continue
                except json.JSONDecodeError:
                    pass
            entries.append(_parse_text_line(line, line_num))

    clusters = cluster_entries(entries)
    timestamps = [e.timestamp for e in entries if e.timestamp is not None]
    time_start = min(timestamps) if timestamps else None
    time_end = max(timestamps) if timestamps else None
    duration = (
        round(max(0.0, (time_end - time_start).total_seconds()), 2)
        if time_start and time_end
        else 0.0
    )

    stats = LogStats(
        total_events=len(entries),
        critical_events=sum(1 for e in entries if e.level == LogLevel.CRITICAL),
        error_events=sum(1 for e in entries if e.level == LogLevel.ERROR),
        warning_events=sum(1 for e in entries if e.level == LogLevel.WARNING),
        info_events=sum(1 for e in entries if e.level in (LogLevel.INFO, LogLevel.DEBUG)),
        unique_services=sorted({e.service for e in entries if e.service and e.service != "unknown"}),
        detected_formats=sorted({e.source_format for e in entries}),
        time_start=time_start,
        time_end=time_end,
        duration_seconds=duration,
        burst_clusters=sum(1 for c in clusters if c.burst_detected),
        timeline=_build_timeline(entries),
    )

    return ParsedLogBundle(
        source_name=source_name,
        entries=entries,
        clusters=clusters,
        stats=stats,
    )


def parse_path(path: Path) -> ParsedLogBundle:
    """Read and parse a single log file or combine all log files in a directory."""
    if path.is_file():
        return parse_logs(path.read_text(encoding="utf-8", errors="replace"), source_name=path.name)

    if path.is_dir():
        combined_chunks: list[str] = []
        for child in sorted(path.iterdir()):
            if child.is_file() and child.suffix.lower() in (".log", ".txt", ".json", ".jsonl", ".ndjson"):
                combined_chunks.append(child.read_text(encoding="utf-8", errors="replace"))
        return parse_logs("\n".join(combined_chunks), source_name=path.name)

    raise FileNotFoundError(f"Log path does not exist: {path}")
