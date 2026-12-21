(() => {
  const state = {
    sourceName: "pasted-logs",
    activeSampleId: null,
    lastReport: null,
    lastMarkdown: "",
  };

  const els = {
    engineStatus: document.getElementById("engine-status"),
    samplesGrid: document.getElementById("samples-grid"),
    logInput: document.getElementById("log-input"),
    sourceNameLabel: document.getElementById("source-name-label"),
    lineCounter: document.getElementById("line-counter"),
    fileInput: document.getElementById("file-input"),
    clearBtn: document.getElementById("clear-btn"),
    analyzeBtn: document.getElementById("analyze-btn"),
    demoToggle: document.getElementById("demo-mode-toggle"),
    errorBanner: document.getElementById("error-banner"),
    loadingState: document.getElementById("loading-state"),
    reportSection: document.getElementById("report-section"),
    severityBadge: document.getElementById("severity-badge"),
    incidentTitle: document.getElementById("incident-title"),
    severityRationale: document.getElementById("severity-rationale"),
    metricTotal: document.getElementById("metric-total"),
    metricErrors: document.getElementById("metric-errors"),
    metricWarnings: document.getElementById("metric-warnings"),
    metricBursts: document.getElementById("metric-bursts"),
    metricConfidence: document.getElementById("metric-confidence"),
    metricEngine: document.getElementById("metric-engine"),
    rootCauseText: document.getElementById("root-cause-text"),
    impactText: document.getElementById("impact-text"),
    factorsList: document.getElementById("factors-list"),
    servicesList: document.getElementById("services-list"),
    timelineChart: document.getElementById("timeline-chart"),
    stakeholderText: document.getElementById("stakeholder-text"),
    runbookList: document.getElementById("runbook-list"),
    checklistProgress: document.getElementById("checklist-progress"),
    evidenceTbody: document.getElementById("evidence-tbody"),
    clustersTbody: document.getElementById("clusters-tbody"),
    copyMdBtn: document.getElementById("copy-md-btn"),
    downloadMdBtn: document.getElementById("download-md-btn"),
    downloadJsonBtn: document.getElementById("download-json-btn"),
    copyStakeholderBtn: document.getElementById("copy-stakeholder-btn"),
  };

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function showError(message) {
    els.errorBanner.textContent = message;
    els.errorBanner.classList.remove("hidden");
  }

  function clearError() {
    els.errorBanner.textContent = "";
    els.errorBanner.classList.add("hidden");
  }

  function updateLineCounter() {
    const text = els.logInput.value.trim();
    const lines = text ? text.split(/\r?\n/).length : 0;
    els.lineCounter.textContent = `${lines} line${lines === 1 ? "" : "s"}`;
    els.sourceNameLabel.textContent = state.sourceName;
  }

  async function fetchHealth() {
    try {
      const res = await fetch("/api/health");
      const data = await res.json();
      if (data.llm_configured) {
        els.engineStatus.textContent = `LLM Ready: ${data.model}`;
        els.engineStatus.className = "pill pill-ok";
      } else {
        els.engineStatus.textContent = "Offline Demo Engine (No API Key Required)";
        els.engineStatus.className = "pill pill-accent";
      }
    } catch {
      els.engineStatus.textContent = "API Unavailable";
      els.engineStatus.className = "pill pill-muted";
    }
  }

  async function fetchSamples() {
    try {
      const res = await fetch("/api/samples");
      const data = await res.json();
      renderSamples(data.samples || []);
    } catch {
      els.samplesGrid.innerHTML = `<p class="hint">Unable to load bundled samples.</p>`;
    }
  }

  function renderSamples(samples) {
    els.samplesGrid.innerHTML = "";
    for (const s of samples) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "sample-card";
      btn.dataset.sampleId = s.id;
      btn.innerHTML = `
        <div class="sample-card-top">
          <span class="sample-title">${escapeHtml(s.title)}</span>
          <span class="pill pill-muted">${escapeHtml(s.format_label)}</span>
        </div>
        <p class="sample-desc">${escapeHtml(s.description)}</p>
        <div class="sample-meta">
          <span>${escapeHtml(s.category)}</span>
          <span>•</span>
          <span>${s.line_count} lines</span>
        </div>
      `;
      btn.addEventListener("click", () => loadSample(s.id, true));
      els.samplesGrid.appendChild(btn);
    }
  }

  async function loadSample(sampleId, autoAnalyze = false) {
    clearError();
    try {
      const res = await fetch(`/api/samples/${encodeURIComponent(sampleId)}`);
      if (!res.ok) {
        throw new Error(`Failed to load sample (${res.status})`);
      }
      const data = await res.json();
      state.activeSampleId = sampleId;
      state.sourceName = data.filename;
      els.logInput.value = data.content;
      updateLineCounter();

      document.querySelectorAll(".sample-card").forEach((card) => {
        card.classList.toggle("active", card.dataset.sampleId === sampleId);
      });

      if (autoAnalyze) {
        await runAnalysis();
      }
    } catch (err) {
      showError(err.message);
    }
  }

  async function runAnalysis() {
    clearError();
    const content = els.logInput.value.trim();
    if (!content) {
      showError("Please select a sample incident, upload a file, or paste logs before running triage.");
      return;
    }

    els.analyzeBtn.disabled = true;
    els.loadingState.classList.remove("hidden");

    try {
      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          content,
          source_name: state.sourceName,
          use_demo: els.demoToggle.checked,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || `Analysis failed with status ${res.status}`);
      }
      state.lastReport = data.report;
      state.lastMarkdown = data.markdown;
      renderReport(data.report);
    } catch (err) {
      showError(err.message);
    } finally {
      els.analyzeBtn.disabled = false;
      els.loadingState.classList.add("hidden");
    }
  }

  function formatUtcTime(iso) {
    if (!iso) return "—";
    try {
      const d = new Date(iso);
      return d.toISOString().slice(11, 19);
    } catch {
      return "—";
    }
  }

  function renderTimeline(buckets) {
    els.timelineChart.innerHTML = "";
    if (!buckets || !buckets.length) {
      els.timelineChart.innerHTML = `<span class="hint" style="margin:auto">No timestamps detected for timeline chart.</span>`;
      return;
    }
    const maxTotal = Math.max(1, ...buckets.map((b) => b.total || 0));
    for (const b of buckets) {
      const col = document.createElement("div");
      col.className = "timeline-bar-col";
      col.title = `${formatUtcTime(b.start)}–${formatUtcTime(b.end)} UTC | Errors: ${b.errors}, Warnings: ${b.warnings}, Info: ${b.info}`;

      const addSeg = (count, cls) => {
        if (!count) return;
        const seg = document.createElement("div");
        seg.className = `bar-seg ${cls}`;
        seg.style.height = `${Math.max(4, Math.round((count / maxTotal) * 76))}px`;
        col.appendChild(seg);
      };
      addSeg(b.errors, "bar-err");
      addSeg(b.warnings, "bar-warn");
      addSeg(b.info, "bar-info");
      els.timelineChart.appendChild(col);
    }
  }

  function updateChecklistProgress() {
    const boxes = els.runbookList.querySelectorAll('input[type="checkbox"]');
    const done = Array.from(boxes).filter((b) => b.checked).length;
    els.checklistProgress.textContent = `${done} / ${boxes.length} completed`;
  }

  function renderReport(report) {
    els.reportSection.classList.remove("hidden");

    const sev = report.severity || "P3";
    els.severityBadge.textContent = sev;
    els.severityBadge.className = `sev-badge sev-${sev.toLowerCase()}`;
    els.incidentTitle.textContent = report.incident_title;
    els.severityRationale.textContent = report.severity_rationale;

    const stats = report.stats || {};
    els.metricTotal.textContent = stats.total_events ?? 0;
    els.metricErrors.textContent = (stats.critical_events ?? 0) + (stats.error_events ?? 0);
    els.metricWarnings.textContent = stats.warning_events ?? 0;
    els.metricBursts.textContent = stats.burst_clusters ?? 0;
    els.metricConfidence.textContent = `${Math.round((report.confidence ?? 0) * 100)}%`;
    els.metricEngine.textContent = `${report.engine} (${report.model || "default"})`;

    els.rootCauseText.textContent = report.probable_root_cause;
    els.impactText.textContent = report.impact_summary;

    els.factorsList.innerHTML = (report.contributing_factors || [])
      .map((f) => `<li>${escapeHtml(f)}</li>`)
      .join("");

    els.servicesList.innerHTML = (report.affected_services || [])
      .map((svc) => `<span class="pill pill-accent">${escapeHtml(svc)}</span>`)
      .join("");

    renderTimeline(stats.timeline || []);
    els.stakeholderText.textContent = report.stakeholder_update;

    // Runbook checklist
    els.runbookList.innerHTML = "";
    (report.remediation_steps || []).forEach((step, idx) => {
      const item = document.createElement("div");
      item.className = "runbook-item";
      const checkboxId = `rb-step-${idx}`;
      item.innerHTML = `
        <input type="checkbox" id="${checkboxId}" />
        <div class="runbook-body">
          <div class="runbook-top">
            <span class="prio-tag prio-${escapeHtml(step.priority)}">${escapeHtml(step.priority.replace("_", " "))}</span>
            <label for="${checkboxId}" class="runbook-action">${escapeHtml(step.action)}</label>
            <span class="runbook-owner">${escapeHtml(step.owner_hint || "On-Call SRE")}</span>
          </div>
          ${step.command_or_check ? `<div class="cmd-block">${escapeHtml(step.command_or_check)}</div>` : ""}
        </div>
      `;
      const cb = item.querySelector("input");
      cb.addEventListener("change", () => {
        item.classList.toggle("done", cb.checked);
        updateChecklistProgress();
      });
      els.runbookList.appendChild(item);
    });
    updateChecklistProgress();

    // Evidence table
    els.evidenceTbody.innerHTML = (report.key_evidence || [])
      .map(
        (ev) => `
        <tr>
          <td><code>${escapeHtml(formatUtcTime(ev.timestamp))}</code></td>
          <td><code>${escapeHtml(ev.service)}</code></td>
          <td class="lvl-${escapeHtml(ev.level)}">${escapeHtml(ev.level)}</td>
          <td>${escapeHtml(ev.message)}</td>
          <td>${ev.trace_id ? `<code>${escapeHtml(ev.trace_id)}</code>` : `<span class="muted">${escapeHtml(ev.note || "")}</span>`}</td>
        </tr>
      `
      )
      .join("");

    // Clusters table
    els.clustersTbody.innerHTML = (report.clusters || [])
      .map(
        (c) => `
        <tr>
          <td class="lvl-${escapeHtml(c.severity)}">
            ${escapeHtml(c.severity)}
            ${c.burst_detected ? `<span class="burst-tag">BURST</span>` : ""}
          </td>
          <td><strong>${c.count}</strong></td>
          <td>${c.peak_rate_per_minute ? `${c.peak_rate_per_minute}/m` : "—"}</td>
          <td>${(c.services || []).map((s) => `<code>${escapeHtml(s)}</code>`).join(", ")}</td>
          <td><code>${escapeHtml(c.signature)}</code></td>
        </tr>
      `
      )
      .join("");

    els.reportSection.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function downloadFile(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function copyText(text, btn, defaultLabel) {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      btn.textContent = "Copied!";
      setTimeout(() => {
        btn.textContent = defaultLabel;
      }, 1500);
    } catch {
      showError("Clipboard permission denied. Use the Export button instead.");
    }
  }

  // Event listeners
  els.logInput.addEventListener("input", () => {
    if (state.activeSampleId) {
      state.activeSampleId = null;
      state.sourceName = "pasted-logs";
      document.querySelectorAll(".sample-card").forEach((c) => c.classList.remove("active"));
    }
    updateLineCounter();
  });

  els.fileInput.addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    clearError();
    state.activeSampleId = null;
    state.sourceName = file.name;
    document.querySelectorAll(".sample-card").forEach((c) => c.classList.remove("active"));
    const text = await file.text();
    els.logInput.value = text;
    updateLineCounter();
    els.fileInput.value = "";
  });

  els.clearBtn.addEventListener("click", () => {
    els.logInput.value = "";
    state.activeSampleId = null;
    state.sourceName = "pasted-logs";
    document.querySelectorAll(".sample-card").forEach((c) => c.classList.remove("active"));
    clearError();
    updateLineCounter();
  });

  els.analyzeBtn.addEventListener("click", runAnalysis);

  els.copyMdBtn.addEventListener("click", () =>
    copyText(state.lastMarkdown, els.copyMdBtn, "Copy Markdown")
  );

  els.copyStakeholderBtn.addEventListener("click", () =>
    copyText(
      state.lastReport?.stakeholder_update || "",
      els.copyStakeholderBtn,
      "Copy Update"
    )
  );

  els.downloadMdBtn.addEventListener("click", () => {
    if (!state.lastMarkdown) return;
    const slug = (state.sourceName || "incident").replace(/\.[^.]+$/, "");
    downloadFile(`${slug}-triage-report.md`, state.lastMarkdown, "text/markdown;charset=utf-8");
  });

  els.downloadJsonBtn.addEventListener("click", () => {
    if (!state.lastReport) return;
    const slug = (state.sourceName || "incident").replace(/\.[^.]+$/, "");
    downloadFile(
      `${slug}-triage-report.json`,
      JSON.stringify(state.lastReport, null, 2),
      "application/json;charset=utf-8"
    );
  });

  // Initialize
  fetchHealth();
  fetchSamples();
  updateLineCounter();
})();
