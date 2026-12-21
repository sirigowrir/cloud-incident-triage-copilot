"""Incident triage and root-cause analysis engine (OpenAI-compatible LLM + offline heuristics)."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Any, Literal

import httpx

from incident_copilot.models import (
    EvidenceItem,
    LogLevel,
    ParsedLogBundle,
    RemediationStep,
    TriageReport,
)

DEFAULT_BASE_URL = "https://api.openai.com/v1"
DEFAULT_MODEL = "gpt-4o-mini"

SeverityCode = Literal["P1", "P2", "P3", "P4"]


@dataclass(frozen=True)
class LLMConfig:
    """Configuration for an OpenAI-compatible chat completions endpoint."""

    api_key: str | None = None
    base_url: str = DEFAULT_BASE_URL
    model: str = DEFAULT_MODEL
    timeout_seconds: float = 45.0

    @classmethod
    def from_env(
        cls,
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
    ) -> LLMConfig:
        resolved_key = api_key if api_key is not None else os.getenv("OPENAI_API_KEY")
        resolved_url = (
            base_url or os.getenv("OPENAI_BASE_URL") or DEFAULT_BASE_URL
        ).rstrip("/")
        resolved_model = model or os.getenv("OPENAI_MODEL") or DEFAULT_MODEL
        return cls(
            api_key=resolved_key.strip() if resolved_key else None,
            base_url=resolved_url,
            model=resolved_model,
        )

    @property
    def is_configured(self) -> bool:
        return bool(self.api_key)


def _select_key_evidence(bundle: ParsedLogBundle, limit: int = 6) -> list[EvidenceItem]:
    """Select the most diagnostic log lines across top error/warning clusters."""
    evidence: list[EvidenceItem] = []
    seen_lines: set[int] = set()

    for cluster in bundle.clusters:
        if len(evidence) >= limit:
            break
        if cluster.severity.rank < LogLevel.WARNING.rank and evidence:
            continue
        for entry in cluster.sample_entries[:2]:
            if entry.line_number in seen_lines:
                continue
            seen_lines.add(entry.line_number)
            note = (
                f"Part of burst cluster ({cluster.count} events, peak {cluster.peak_rate_per_minute:.0f}/min)"
                if cluster.burst_detected
                else f"Clustered event ({cluster.count} occurrences)"
            )
            evidence.append(
                EvidenceItem(
                    timestamp=entry.timestamp,
                    service=entry.service,
                    level=entry.level,
                    message=entry.message,
                    line_number=entry.line_number,
                    trace_id=entry.trace_id,
                    note=note,
                )
            )
            if len(evidence) >= limit:
                break

    if not evidence and bundle.entries:
        for entry in bundle.entries[:limit]:
            evidence.append(
                EvidenceItem(
                    timestamp=entry.timestamp,
                    service=entry.service,
                    level=entry.level,
                    message=entry.message,
                    line_number=entry.line_number,
                    trace_id=entry.trace_id,
                    note="Observed event",
                )
            )

    evidence.sort(key=lambda item: (item.timestamp is None, item.timestamp or 0, item.line_number or 0))
    return evidence


def _assess_severity(
    bundle: ParsedLogBundle,
    *,
    pattern_boost: int = 0,
    outage_keywords_hit: bool = False,
) -> tuple[SeverityCode, str]:
    """Score incident severity (P1-P4) from error density, blast radius, and bursts."""
    stats = bundle.stats
    error_total = stats.critical_events + stats.error_events
    total = max(1, stats.total_events)
    error_ratio = error_total / total
    service_count = len(stats.unique_services)

    score = pattern_boost
    reasons: list[str] = []

    if stats.critical_events >= 2:
        score += 3
        reasons.append(f"{stats.critical_events} critical events/alerts")
    elif stats.critical_events == 1:
        score += 2
        reasons.append("1 critical event/alert")

    if error_total >= 8 or error_ratio >= 0.45:
        score += 3
        reasons.append(f"high error density ({error_total}/{stats.total_events} events, {error_ratio:.0%})")
    elif error_total >= 3 or error_ratio >= 0.2:
        score += 2
        reasons.append(f"elevated error volume ({error_total} errors)")
    elif error_total >= 1:
        score += 1
        reasons.append(f"{error_total} error event(s)")

    if stats.burst_clusters >= 2:
        score += 2
        reasons.append(f"{stats.burst_clusters} correlated error bursts")
    elif stats.burst_clusters == 1:
        score += 1
        reasons.append("1 anomalous error burst")

    if service_count >= 3:
        score += 2
        reasons.append(f"multi-service blast radius ({service_count} services)")
    elif service_count == 2:
        score += 1
        reasons.append("2 affected services")

    if outage_keywords_hit:
        score += 1
        reasons.append("active availability/outage indicators detected")

    if score >= 8:
        sev: SeverityCode = "P1"
    elif score >= 5:
        sev = "P2"
    elif score >= 3:
        sev = "P3"
    else:
        sev = "P4"

    rationale = f"Assigned {sev} based on " + (", ".join(reasons) if reasons else "low-volume diagnostic logs") + "."
    return sev, rationale


@dataclass(frozen=True)
class _PatternRule:
    name: str
    keywords: tuple[str, ...]
    title_template: str
    root_cause_template: str
    impact_template: str
    contributing_factors: tuple[str, ...]
    remediation: tuple[tuple[Literal["immediate", "short_term", "follow_up"], str, str, str], ...]
    severity_boost: int = 1


_PATTERN_RULES: tuple[_PatternRule, ...] = (
    _PatternRule(
        name="api_gateway_cascade",
        keywords=(
            "502",
            "504",
            "bad gateway",
            "gateway timeout",
            "upstream timed out",
            "upstream timeout",
            "circuit breaker",
            "deadline exceeded",
            "upstream connect error",
        ),
        title_template="API Gateway 502/504 Cascading Upstream Timeout ({primary_service})",
        root_cause_template=(
            "Upstream latency degradation and request timeouts in {upstream_hint} triggered "
            "retry amplification and circuit-breaker tripping, cascading into HTTP 502/504 "
            "responses at {primary_service}."
        ),
        impact_template=(
            "External and downstream callers experienced elevated 5xx failures across "
            "{service_list} ({error_count} error/critical events observed over {duration_str})."
        ),
        contributing_factors=(
            "Synchronized upstream timeout thresholds allowing in-flight requests to pile up at the gateway.",
            "Aggressive client/proxy retries amplifying load on the degraded downstream dependency.",
            "Circuit breaker transitioning to OPEN state after consecutive health/timeout failures.",
        ),
        remediation=(
            (
                "immediate",
                "Verify upstream service health, pod readiness, and saturation metrics for the failing backend.",
                "kubectl get pods -A | grep -E 'payment|checkout|gateway' && kubectl top pods",
                "On-Call SRE",
            ),
            (
                "immediate",
                "Inspect recent deployments or config changes to upstream dependencies and roll back if correlated.",
                "kubectl rollout history deployment/payments-service && kubectl rollout status deployment/payments-service",
                "Service Owner",
            ),
            (
                "short_term",
                "Enable/tune load shedding or rate limits at the API gateway and widen upstream pool capacity to drain queues.",
                "Check gateway upstream timeout > downstream p99 budget and cap retry attempts to <= 1 with jitter.",
                "Platform / Edge Team",
            ),
            (
                "follow_up",
                "Audit end-to-end timeout budgets, circuit-breaker thresholds, and distributed trace propagation.",
                "Add synthetic SLO burn alerts on upstream p99 latency before 502/504 saturation occurs.",
                "SRE + Backend Team",
            ),
        ),
        severity_boost=2,
    ),
    _PatternRule(
        name="postgres_pool_exhaustion",
        keywords=(
            "connection pool",
            "queuepool",
            "remaining connection slots",
            "too many clients",
            "too many connections",
            "pgbouncer",
            "postgres",
            "postgresql",
            "lock timeout",
            "deadlock",
            "idle in transaction",
            "pool exhausted",
        ),
        title_template="PostgreSQL Connection Pool Exhaustion & Lock Contention ({primary_service})",
        root_cause_template=(
            "Database connection slots and application pools saturated on {primary_service} "
            "(and dependent services: {service_list}), driven by long-running queries or lock "
            "contention holding connections open until new checkout requests timed out."
        ),
        impact_template=(
            "Database-backed API requests and background workers failed to acquire connections "
            "({error_count} error/critical events over {duration_str}), causing transaction failures and elevated latency."
        ),
        contributing_factors=(
            "Long-running or unindexed queries holding table/row locks and blocking concurrent writers.",
            "Application connection pool limits (QueuePool / max_connections) reached under queued request backlog.",
            "Missing or overly permissive statement_timeout / idle_in_transaction_session_timeout settings.",
        ),
        remediation=(
            (
                "immediate",
                "Identify blocking and long-running PostgreSQL sessions holding locks or connections.",
                "SELECT pid, usename, state, now() - query_start AS duration, wait_event_type, left(query, 120) FROM pg_stat_activity WHERE state != 'idle' ORDER BY duration DESC;",
                "Database SRE",
            ),
            (
                "immediate",
                "Terminate runaway analytical/blocking queries (prefer pg_cancel_backend before pg_terminate_backend).",
                "SELECT pg_cancel_backend(<blocking_pid>); -- escalate to pg_terminate_backend(<pid>) if stuck",
                "Database SRE",
            ),
            (
                "short_term",
                "Verify PgBouncer / application pool sizing and route read-heavy/reporting workloads to a read replica.",
                "SHOW POOLS; (PgBouncer) and review max_connections vs total app replica pool count.",
                "Backend / Data Team",
            ),
            (
                "follow_up",
                "Enforce statement_timeout, lock_timeout, and idle_in_transaction_session_timeout; add pool utilization alerts at 80%.",
                "ALTER ROLE app_user SET statement_timeout = '15s'; ALTER ROLE app_user SET idle_in_transaction_session_timeout = '30s';",
                "Database Engineering",
            ),
        ),
        severity_boost=2,
    ),
    _PatternRule(
        name="node_volume_attach",
        keywords=(
            "failedattachvolume",
            "multi-attach",
            "failedscheduling",
            "volumeattachment",
            "persistentvolume",
            "kubepersistentvolume",
            "nodediskpressure",
            "kubepodnotready",
            "attachvolume",
            "csi",
            "mountvolume",
            "unschedulable",
        ),
        title_template="Compute Node Scheduling & PersistentVolume Attach Failure ({primary_service})",
        root_cause_template=(
            "Stateful workload pods failed to start because PersistentVolumes could not be "
            "detached/re-attached across compute nodes (e.g., Multi-Attach / CSI attach timeout) "
            "compounded by node scheduling constraints or disk pressure."
        ),
        impact_template=(
            "Stateful services ({service_list}) remained unready or unschedulable "
            "({error_count} critical/error alerts over {duration_str}), degrading data ingestion and query availability."
        ),
        contributing_factors=(
            "Stale VolumeAttachment objects still bound to an unhealthy or cordoned compute node.",
            "Node disk/resource pressure or zone affinity constraints preventing pod rescheduling.",
            "CSI node/controller driver attach timeouts delaying volume handoff.",
        ),
        remediation=(
            (
                "immediate",
                "Inspect pod events, VolumeAttachment state, and target compute node conditions.",
                "kubectl describe pod <pod-name> && kubectl get volumeattachment && kubectl describe node <node-name>",
                "Infrastructure SRE",
            ),
            (
                "immediate",
                "Cordon the impaired node, confirm old pod termination, and clear stale VolumeAttachments only after verifying I/O has stopped.",
                "kubectl cordon <impaired-node> && kubectl get pods --all-namespaces --field-selector spec.nodeName=<impaired-node>",
                "Infrastructure SRE",
            ),
            (
                "short_term",
                "Inspect CSI controller/node driver logs and reclaim disk space or replace the degraded compute node.",
                "kubectl -n kube-system logs -l app=ebs-csi-controller --tail=100",
                "Cloud Platform Team",
            ),
            (
                "follow_up",
                "Configure PodDisruptionBudgets, multi-AZ topology spread constraints, and automated node auto-repair.",
                "Review storage class volumeBindingMode: WaitForFirstConsumer and CSI detach timeout tuning.",
                "Platform Engineering",
            ),
        ),
        severity_boost=2,
    ),
    _PatternRule(
        name="oom_crashloop",
        keywords=(
            "oomkilled",
            "out of memory",
            "crashloopbackoff",
            "exit code 137",
            "exitcode=137",
            "memory limit",
            "cannot allocate memory",
        ),
        title_template="Container OOMKilled & CrashLoopBackOff Instability ({primary_service})",
        root_cause_template=(
            "Container processes in {primary_service} exceeded their configured memory limits "
            "and were terminated by the kernel OOM killer (SIGKILL / exit 137), entering a restart loop."
        ),
        impact_template=(
            "Reduced replica capacity and intermittent request failures across {service_list} "
            "({error_count} error/critical events)."
        ),
        contributing_factors=(
            "Memory leak or unbounded in-memory caching/buffering under burst traffic.",
            "Container memory limits set too close to steady-state working set.",
        ),
        remediation=(
            (
                "immediate",
                "Confirm OOMKill termination reason and inspect memory usage right before crash.",
                "kubectl describe pod <pod-name> | grep -A5 'Last State'",
                "On-Call SRE",
            ),
            (
                "immediate",
                "Temporarily increase memory limit or roll back the most recent release to restore stability.",
                "kubectl rollout undo deployment/<service-name>",
                "Service Owner",
            ),
            (
                "follow_up",
                "Capture heap profiles under load and add memory saturation alerts at 80% of container limit.",
                "Enable continuous profiling / heap dump on OOM in staging.",
                "Backend Engineering",
            ),
        ),
        severity_boost=2,
    ),
    _PatternRule(
        name="dns_tls_auth",
        keywords=(
            "servfail",
            "nxdomain",
            "coredns",
            "x509",
            "certificate has expired",
            "tls handshake",
            "unauthorized",
            "jwt expired",
            "dns lookup failed",
        ),
        title_template="DNS / TLS / Authentication Failure Spike ({primary_service})",
        root_cause_template=(
            "Service-to-service or edge communication failed during DNS resolution, TLS handshake, "
            "or token verification affecting {service_list}."
        ),
        impact_template=(
            "Requests failed before reaching application logic ({error_count} error/critical events over {duration_str})."
        ),
        contributing_factors=(
            "Expired TLS certificate, misconfigured rotation, or CoreDNS/resolver saturation.",
            "Identity provider / JWKS endpoint latency or key rotation mismatch.",
        ),
        remediation=(
            (
                "immediate",
                "Verify certificate expiration dates and DNS resolution from within the affected cluster/VPC.",
                "openssl s_client -connect <host>:443 -servername <host> 2>/dev/null | openssl x509 -noout -dates",
                "Security / Platform SRE",
            ),
            (
                "short_term",
                "Trigger certificate renewal (e.g. cert-manager) or scale CoreDNS replicas if lookup timeouts persist.",
                "kubectl get certificates -A && kubectl -n kube-system get pods -l k8s-app=kube-dns",
                "Platform Team",
            ),
            (
                "follow_up",
                "Add automated expiry monitoring (< 14 days) and synthetic DNS/TLS probes.",
                "Verify alert routing for cert-manager and CoreDNS error budgets.",
                "SRE Team",
            ),
        ),
        severity_boost=1,
    ),
)


def _format_duration(seconds: float) -> str:
    if seconds <= 0:
        return "an instantaneous window"
    if seconds < 60:
        return f"{seconds:.0f}s"
    minutes, rem = divmod(int(seconds), 60)
    if minutes < 60:
        return f"{minutes}m {rem}s"
    hours, rem_min = divmod(minutes, 60)
    return f"{hours}h {rem_min}m"


def _run_heuristic_triage(bundle: ParsedLogBundle) -> TriageReport:
    """Deterministic, zero-dependency offline heuristic & pattern triage engine."""
    stats = bundle.stats
    corpus = "\n".join(
        [
            *(e.message.lower() for e in bundle.entries),
            *(str(e.metadata.get("alertname", "")).lower() for e in bundle.entries),
        ]
    )

    best_rule: _PatternRule | None = None
    best_hits = 0
    for rule in _PATTERN_RULES:
        hits = sum(1 for kw in rule.keywords if kw in corpus)
        if hits > best_hits:
            best_hits = hits
            best_rule = rule

    services = stats.unique_services or ["unknown-service"]
    primary_service = services[0]
    # Prefer the service with the most error events as primary
    error_counts_by_svc: dict[str, int] = {}
    for entry in bundle.entries:
        if entry.level in (LogLevel.CRITICAL, LogLevel.ERROR) and entry.service != "unknown":
            error_counts_by_svc[entry.service] = error_counts_by_svc.get(entry.service, 0) + 1
    if error_counts_by_svc:
        primary_service = max(error_counts_by_svc.items(), key=lambda kv: kv[1])[0]

    other_services = [s for s in services if s != primary_service]
    upstream_hint = other_services[0] if other_services else "downstream dependencies"
    service_list = ", ".join(services[:6])
    error_count = stats.critical_events + stats.error_events
    duration_str = _format_duration(stats.duration_seconds)
    evidence = _select_key_evidence(bundle, limit=6)

    if best_rule is not None and best_hits >= 2:
        severity, sev_rationale = _assess_severity(
            bundle,
            pattern_boost=best_rule.severity_boost,
            outage_keywords_hit=True,
        )
        fmt_ctx = {
            "primary_service": primary_service,
            "upstream_hint": upstream_hint,
            "service_list": service_list,
            "error_count": error_count,
            "duration_str": duration_str,
        }
        title = best_rule.title_template.format(**fmt_ctx)
        root_cause = best_rule.root_cause_template.format(**fmt_ctx)
        impact = best_rule.impact_template.format(**fmt_ctx)
        factors = list(best_rule.contributing_factors)
        if stats.burst_clusters > 0:
            top_burst = next((c for c in bundle.clusters if c.burst_detected), None)
            if top_burst:
                factors.append(
                    f"Anomalous burst detected: '{top_burst.signature[:90]}' "
                    f"({top_burst.count} events, peak {top_burst.peak_rate_per_minute:.0f}/min)."
                )
        remediation = [
            RemediationStep(
                priority=prio,
                action=action,
                command_or_check=cmd,
                owner_hint=owner,
            )
            for prio, action, cmd, owner in best_rule.remediation
        ]
        confidence = min(0.94, 0.72 + 0.05 * best_hits)
    else:
        severity, sev_rationale = _assess_severity(bundle, pattern_boost=0)
        top_cluster = bundle.clusters[0] if bundle.clusters else None
        if top_cluster and error_count > 0:
            title = f"Elevated {top_cluster.severity.value} Anomaly in {primary_service}"
            root_cause = (
                f"Primary failure signature '{top_cluster.signature}' occurred {top_cluster.count} "
                f"time(s) across {', '.join(top_cluster.services)}, accounting for the dominant "
                f"error signal in {bundle.source_name}."
            )
            impact = (
                f"Observed {error_count} error/critical and {stats.warning_events} warning events "
                f"across {service_list} over {duration_str}."
            )
        else:
            title = f"Operational Log Review — {primary_service}"
            root_cause = (
                "No high-severity outage signature detected. Logs primarily contain informational "
                "or low-volume warning events."
            )
            impact = (
                f"Analyzed {stats.total_events} events across {service_list} with "
                f"{error_count} error(s) and {stats.warning_events} warning(s)."
            )

        factors = [
            f"Top cluster count: {top_cluster.count} events ({top_cluster.severity.value})"
            if top_cluster
            else "No clustered anomalies found.",
            f"Detected log formats: {', '.join(stats.detected_formats) or 'unknown'}.",
        ]
        remediation = [
            RemediationStep(
                priority="immediate",
                action=f"Inspect live logs and health checks for {primary_service} around the first observed error.",
                command_or_check=f"kubectl logs -l app={primary_service} --since=15m --tail=200",
                owner_hint="On-Call SRE",
            ),
            RemediationStep(
                priority="short_term",
                action="Correlate recent deployments, config changes, and downstream dependency metrics for affected services.",
                command_or_check=f"Review dashboards & traces for: {service_list}",
                owner_hint="Service Owner",
            ),
            RemediationStep(
                priority="follow_up",
                action="Add structured error alerts and runbook coverage for the observed failure signature.",
                command_or_check="Document root cause and detection gap in post-incident review.",
                owner_hint="SRE Team",
            ),
        ]
        confidence = 0.65 if error_count > 0 else 0.55

    stakeholder_update = (
        f"[{severity}] {title}: We are investigating an incident impacting {service_list}. "
        f"Initial triage points to {root_cause[0].lower() + root_cause[1:]} "
        f"On-call engineers are executing immediate mitigation steps ({remediation[0].action.rstrip('.')}). "
        f"Next status update in 15 minutes or upon recovery."
    )

    return TriageReport(
        incident_title=title,
        severity=severity,
        severity_rationale=sev_rationale,
        confidence=round(confidence, 2),
        engine="heuristic",
        model="offline-heuristic-v1",
        source_name=bundle.source_name,
        probable_root_cause=root_cause,
        contributing_factors=factors,
        affected_services=services,
        impact_summary=impact,
        key_evidence=evidence,
        remediation_steps=remediation,
        stakeholder_update=stakeholder_update,
        clusters=bundle.clusters[:12],
        stats=stats,
    )


def _build_llm_prompt(bundle: ParsedLogBundle) -> str:
    """Build a compact, structured context payload for the LLM triage call."""
    stats = bundle.stats
    top_clusters = [
        {
            "cluster_id": c.cluster_id,
            "severity": c.severity.value,
            "count": c.count,
            "burst_detected": c.burst_detected,
            "peak_rate_per_minute": c.peak_rate_per_minute,
            "services": c.services,
            "trace_ids": c.trace_ids[:4],
            "signature": c.signature,
            "sample_message": c.sample_entries[0].message if c.sample_entries else "",
        }
        for c in bundle.clusters[:10]
    ]
    sample_lines = [
        {
            "line": e.line_number,
            "ts": e.timestamp.isoformat() if e.timestamp else None,
            "level": e.level.value,
            "service": e.service,
            "trace_id": e.trace_id,
            "message": e.message[:300],
        }
        for e in _select_key_evidence(bundle, limit=10)
    ]

    payload = {
        "source_name": bundle.source_name,
        "stats": {
            "total_events": stats.total_events,
            "critical_events": stats.critical_events,
            "error_events": stats.error_events,
            "warning_events": stats.warning_events,
            "unique_services": stats.unique_services,
            "detected_formats": stats.detected_formats,
            "duration_seconds": stats.duration_seconds,
            "burst_clusters": stats.burst_clusters,
        },
        "top_clusters": top_clusters,
        "key_log_samples": sample_lines,
    }
    return (
        "Analyze the following normalized cloud incident log summary and return ONLY a valid JSON "
        "object matching this exact schema:\n"
        "{\n"
        '  "incident_title": "string",\n'
        '  "severity": "P1" | "P2" | "P3" | "P4",\n'
        '  "severity_rationale": "string",\n'
        '  "confidence": 0.0 to 1.0,\n'
        '  "probable_root_cause": "string",\n'
        '  "contributing_factors": ["string"],\n'
        '  "affected_services": ["string"],\n'
        '  "impact_summary": "string",\n'
        '  "key_evidence": [\n'
        "    {\n"
        '      "timestamp": "ISO-8601 string or null",\n'
        '      "service": "string",\n'
        '      "level": "CRITICAL"|"ERROR"|"WARNING"|"INFO"|"DEBUG"|"UNKNOWN",\n'
        '      "message": "string",\n'
        '      "line_number": integer or null,\n'
        '      "trace_id": "string or null",\n'
        '      "note": "string"\n'
        "    }\n"
        "  ],\n"
        '  "remediation_steps": [\n'
        "    {\n"
        '      "priority": "immediate" | "short_term" | "follow_up",\n'
        '      "action": "string",\n'
        '      "command_or_check": "string or null",\n'
        '      "owner_hint": "string"\n'
        "    }\n"
        "  ],\n"
        '  "stakeholder_update": "concise 2-3 sentence stakeholder update"\n'
        "}\n\n"
        f"INCIDENT DATA:\n{json.dumps(payload, indent=2)}"
    )


def _extract_json_object(text: str) -> dict[str, Any]:
    """Extract a JSON object from raw or markdown-fenced LLM output."""
    cleaned = text.strip()
    fenced = re.search(r"```(?:json)?\s*(\{.*\})\s*```", cleaned, re.DOTALL)
    if fenced:
        cleaned = fenced.group(1)
    else:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end != -1 and end > start:
            cleaned = cleaned[start : end + 1]
    data = json.loads(cleaned)
    if not isinstance(data, dict):
        raise ValueError("LLM response did not decode to a JSON object.")
    return data


def _run_llm_triage(
    bundle: ParsedLogBundle,
    config: LLMConfig,
    *,
    http_client: httpx.Client | None = None,
) -> TriageReport:
    """Call an OpenAI-compatible chat completions API and validate structured JSON output."""
    if not config.api_key:
        raise ValueError("OPENAI_API_KEY is required for LLM triage.")

    endpoint = f"{config.base_url}/chat/completions"
    headers = {
        "Authorization": f"Bearer {config.api_key}",
        "Content-Type": "application/json",
    }
    request_body = {
        "model": config.model,
        "temperature": 0.1,
        "response_format": {"type": "json_object"},
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are a Principal Site Reliability Engineer and Cloud Operations Incident "
                    "Commander. Produce concise, evidence-backed incident triage reports in strict JSON."
                ),
            },
            {
                "role": "user",
                "content": _build_llm_prompt(bundle),
            },
        ],
    }

    owns_client = http_client is None
    client = http_client or httpx.Client(timeout=config.timeout_seconds)
    try:
        response = client.post(endpoint, headers=headers, json=request_body)
        response.raise_for_status()
        body = response.json()
    finally:
        if owns_client:
            client.close()

    content = body["choices"][0]["message"]["content"]
    parsed = _extract_json_object(content)

    # Hydrate defaults for optional fields if omitted by smaller models
    parsed.setdefault("affected_services", bundle.stats.unique_services or ["unknown"])
    parsed.setdefault("confidence", 0.8)
    parsed.setdefault("contributing_factors", [])
    if not parsed.get("key_evidence"):
        parsed["key_evidence"] = [e.model_dump(mode="json") for e in _select_key_evidence(bundle, limit=6)]

    return TriageReport(
        **parsed,
        engine="llm",
        model=config.model,
        source_name=bundle.source_name,
        clusters=bundle.clusters[:12],
        stats=bundle.stats,
    )


def triage_bundle(
    bundle: ParsedLogBundle,
    *,
    use_demo: bool = False,
    llm_config: LLMConfig | None = None,
    http_client: httpx.Client | None = None,
    fallback_on_error: bool = False,
) -> TriageReport:
    """Run incident triage on a parsed log bundle using LLM or offline heuristics."""
    config = llm_config or LLMConfig.from_env()
    if use_demo or not config.is_configured:
        return _run_heuristic_triage(bundle)

    try:
        return _run_llm_triage(bundle, config, http_client=http_client)
    except Exception:
        if fallback_on_error:
            return _run_heuristic_triage(bundle)
        raise
