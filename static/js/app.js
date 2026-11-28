/**
 * Cybersecurity Defensive Analysis Lab - Application Controller
 */

let appState = {
    currentAnalysis: null,
    timelineFilters: {
        severity: "ALL",
        authResult: "ALL",
        eventType: "ALL",
        search: ""
    }
};

document.addEventListener("DOMContentLoaded", () => {
    initNavigation();
    initUploadHandlers();
    initTimelineFilters();
    initReportExportHandlers();
    initPresetButtons();
    loadCurrentOrDefaultAnalysis();
    initTask3Investigation();
});

// Navigation Tab Switching
function initNavigation() {
    const tabs = document.querySelectorAll(".nav-tab");
    tabs.forEach(tab => {
        tab.addEventListener("click", () => {
            tabs.forEach(t => t.classList.remove("active"));
            tab.classList.add("active");

            const targetPaneId = tab.getAttribute("data-tab");
            document.querySelectorAll(".tab-pane").forEach(pane => {
                pane.classList.remove("active");
            });

            const targetPane = document.getElementById(targetPaneId);
            if (targetPane) {
                targetPane.classList.add("active");
            }
        });
    });
}

// Preset Buttons Loader
function initPresetButtons() {
    document.querySelectorAll(".preset-btn").forEach(btn => {
        btn.addEventListener("click", async () => {
            const presetId = btn.getAttribute("data-preset");
            if (!presetId) return;
            await loadPreset(presetId);
        });
    });
}

async function loadPreset(presetId) {
    try {
        SOCComponents.showToast(`Loading dataset preset '${presetId}'...`, "info");
        const res = await fetch(`/api/logs/load-preset/${presetId}`, { method: "POST" });
        if (!res.ok) {
            const err = await res.json();
            throw new Error(err.error || "Failed to load preset");
        }
        const data = await res.json();
        appState.currentAnalysis = data;
        renderAllDashboardData(data);
        SOCComponents.showToast(`Dataset loaded successfully: ${data.dataset_name}`, "success");
    } catch (err) {
        SOCComponents.showToast(`Error: ${err.message}`, "error");
    }
}

// Drag & Drop and File Input Uploads
function initUploadHandlers() {
    const dropzone = document.getElementById("logDropzone");
    const fileInput = document.getElementById("logFileInput");

    if (dropzone && fileInput) {
        dropzone.addEventListener("click", () => fileInput.click());

        dropzone.addEventListener("dragover", (e) => {
            e.preventDefault();
            dropzone.classList.add("dragover");
        });

        dropzone.addEventListener("dragleave", () => {
            dropzone.classList.remove("dragover");
        });

        dropzone.addEventListener("drop", (e) => {
            e.preventDefault();
            dropzone.classList.remove("dragover");
            if (e.dataTransfer.files && e.dataTransfer.files[0]) {
                handleFileUpload(e.dataTransfer.files[0]);
            }
        });

        fileInput.addEventListener("change", () => {
            if (fileInput.files && fileInput.files[0]) {
                handleFileUpload(fileInput.files[0]);
            }
        });
    }
}

async function handleFileUpload(file) {
    if (!file.name.endsWith(".csv") && !file.name.endsWith(".txt")) {
        SOCComponents.showToast("Please upload a valid .csv or .txt authentication log.", "error");
        return;
    }

    SOCComponents.showToast(`Ingesting and validating ${file.name}...`, "info");
    const formData = new FormData();
    formData.append("file", file);

    try {
        const res = await fetch("/api/logs/upload", {
            method: "POST",
            body: formData
        });

        if (!res.ok) {
            const err = await res.json();
            throw new Error(err.error || err.detail || "Upload failed");
        }

        const data = await res.json();
        appState.currentAnalysis = data;
        renderAllDashboardData(data);
        SOCComponents.showToast(`Log analysis complete for ${file.name}!`, "success");
    } catch (err) {
        SOCComponents.showToast(`Upload failed: ${err.message}`, "error");
    }
}

// Initial Data Load
async function loadCurrentOrDefaultAnalysis() {
    try {
        const res = await fetch("/api/logs/current");
        if (res.ok) {
            const data = await res.json();
            appState.currentAnalysis = data;
            renderAllDashboardData(data);
        } else {
            // Load full synthetic preset as default
            await loadPreset("full_synthetic");
        }
    } catch (err) {
        console.warn("Could not load current analysis, loading preset full_synthetic", err);
        await loadPreset("full_synthetic");
    }
}

// Render All Modules
function renderAllDashboardData(data) {
    if (!data) return;

    // Active Dataset Indicator
    const dsName = document.getElementById("activeDatasetName");
    if (dsName) dsName.innerText = data.dataset_name;

    // 1. KPI Cards
    const b = data.baseline;
    setKpi("kpiTotalAttempts", b.total_attempts.toLocaleString());
    setKpi("kpiSuccessAttempts", b.successful_attempts.toLocaleString());
    setKpi("kpiSuccessRate", `${((b.successful_attempts / Math.max(b.total_attempts, 1)) * 100).toFixed(1)}%`);
    setKpi("kpiFailedAttempts", b.failed_attempts.toLocaleString());
    setKpi("kpiFailedRate", `${b.failure_rate_percent.toFixed(1)}% failure rate`);
    setKpi("kpiUniqueIps", b.unique_source_ips.toLocaleString());
    setKpi("kpiSuspiciousIndicators", b.suspicious_indicator_count.toLocaleString());
    setKpi("kpiActiveClusters", data.attack_clusters.length.toLocaleString());

    // 2. Charts
    SOCCharts.renderTimeSeries("timeSeriesChartContainer", data.time_series);
    SOCCharts.renderSeverityDonut("severityDonutContainer", data.severity_breakdown);

    // 3. Top IPs and Users Tables
    renderTopIpsTable(data.top_source_ips);
    renderTopUsersTable(data.top_targeted_users);

    // 4. Recent Incidents List in Dashboard
    renderRecentIncidents(data.attack_clusters);

    // 5. Validation Panel in Log Analyzer
    renderValidationPanel(data.validation, b);

    // 6. Mistake vs Attack Heuristics
    SOCComponents.renderMistakeVsAttackCards(data.mistake_evaluations);

    // 7. Timeline
    SOCComponents.renderTimelineTable(data.timeline, appState.timelineFilters);

    // 8. Threat Model
    SOCComponents.renderThreatModelCards(data.threat_models);

    // 9. Recommendations
    SOCComponents.renderRecommendations(data.recommendations);

    // 10. Update Tab Badges
    const badgeClusters = document.getElementById("badgeClusters");
    if (badgeClusters) badgeClusters.innerText = data.attack_clusters.length;
    const badgeTimeline = document.getElementById("badgeTimeline");
    if (badgeTimeline) badgeTimeline.innerText = data.timeline.length;
    const badgeThreats = document.getElementById("badgeThreats");
    if (badgeThreats) badgeThreats.innerText = data.threat_models.length;
}

function setKpi(elementId, value) {
    const el = document.getElementById(elementId);
    if (el) el.innerText = value;
}

function renderTopIpsTable(topIps) {
    const tbody = document.getElementById("topIpsTableBody");
    if (!tbody) return;

    if (!topIps || topIps.length === 0) {
        tbody.innerHTML = `<tr><td colspan="5" style="text-align: center; color: var(--text-muted);">No IP telemetry available.</td></tr>`;
        return;
    }

    tbody.innerHTML = topIps.slice(0, 8).map(item => `
        <tr>
            <td><code>${item.ip}</code></td>
            <td style="font-family: monospace;">${item.total}</td>
            <td style="color: #f87171; font-family: monospace; font-weight: 700;">${item.failures}</td>
            <td style="font-family: monospace;">${item.unique_targets}</td>
            <td>
                ${item.is_anomalous ? '<span class="badge badge-critical">ANOMALOUS</span>' : '<span class="badge badge-info">NOMINAL</span>'}
            </td>
        </tr>
    `).join("");
}

function renderTopUsersTable(topUsers) {
    const tbody = document.getElementById("topUsersTableBody");
    if (!tbody) return;

    if (!topUsers || topUsers.length === 0) {
        tbody.innerHTML = `<tr><td colspan="5" style="text-align: center; color: var(--text-muted);">No user telemetry available.</td></tr>`;
        return;
    }

    tbody.innerHTML = topUsers.slice(0, 8).map(item => `
        <tr>
            <td><strong style="color: #f1f5f9;">${item.username}</strong></td>
            <td style="font-family: monospace;">${item.total}</td>
            <td style="color: #f87171; font-family: monospace; font-weight: 700;">${item.failures}</td>
            <td style="font-family: monospace;">${item.unique_ips}</td>
            <td>
                ${item.is_targeted ? '<span class="badge badge-high">TARGETED</span>' : '<span class="badge badge-info">NOMINAL</span>'}
            </td>
        </tr>
    `).join("");
}

function renderRecentIncidents(clusters) {
    const container = document.getElementById("recentIncidentsContainer");
    if (!container) return;

    if (!clusters || clusters.length === 0) {
        container.innerHTML = `
            <div style="text-align: center; padding: 24px; color: var(--accent-emerald);">
                ✓ No active attack clusters or suspicious anomalies detected.
            </div>`;
        return;
    }

    container.innerHTML = clusters.map(c => {
        const sevClass = c.severity.toLowerCase();
        const badgeClass = `badge-${sevClass}`;
        return `
            <div class="incident-card ${sevClass}">
                <div class="incident-header">
                    <div>
                        <span class="incident-title">${c.id}: ${c.description}</span>
                        <div style="font-size: 0.78rem; color: #94a3b8; font-family: monospace; margin-top: 2px;">
                            Origin IP: <strong style="color: var(--accent-cyan);">${c.source_ip}</strong> | Window: ${c.start_time} to ${c.end_time}
                        </div>
                    </div>
                    <span class="badge ${badgeClass}">${c.severity}</span>
                </div>
                <div style="display: flex; gap: 16px; margin: 8px 0; font-size: 0.82rem; font-family: monospace;">
                    <span>Attempts: <strong>${c.attempt_count}</strong></span>
                    <span>Failures: <strong style="color: #f87171;">${c.failure_count}</strong></span>
                    <span>Velocity: <strong style="color: #fbbf24;">${c.velocity_attempts_per_minute} req/min</strong></span>
                    <span>Targets: <strong>${c.target_users.slice(0, 3).join(", ")}${c.target_users.length > 3 ? ` (+${c.target_users.length - 3})` : ''}</strong></span>
                </div>
                <div style="font-size: 0.78rem; color: #cbd5e1; background: #090e1a; padding: 6px 10px; border-radius: 4px;">
                    ${c.indicators.join(" • ")}
                </div>
            </div>
        `;
    }).join("");
}

function renderValidationPanel(validation, baseline) {
    const vPanel = document.getElementById("validationSummaryPanel");
    if (!vPanel) return;

    const hasErrors = validation.malformed_rows > 0 || validation.duplicate_rows > 0 || validation.validation_errors.length > 0;
    const errList = validation.validation_errors.slice(0, 8);

    vPanel.innerHTML = `
        <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; margin-bottom: 16px;">
            <div style="background: var(--bg-inset); border: 1px solid var(--border-color); padding: 10px; border-radius: 4px; text-align: center;">
                <div style="font-size: 1.4rem; font-family: monospace; font-weight: 700; color: #38bdf8;">${validation.total_raw_rows}</div>
                <div style="font-size: 0.72rem; color: #94a3b8; text-transform: uppercase;">Total Raw Lines</div>
            </div>
            <div style="background: var(--bg-inset); border: 1px solid var(--border-color); padding: 10px; border-radius: 4px; text-align: center;">
                <div style="font-size: 1.4rem; font-family: monospace; font-weight: 700; color: #34d399;">${validation.valid_rows}</div>
                <div style="font-size: 0.72rem; color: #94a3b8; text-transform: uppercase;">Valid Records</div>
            </div>
            <div style="background: var(--bg-inset); border: 1px solid var(--border-color); padding: 10px; border-radius: 4px; text-align: center;">
                <div style="font-size: 1.4rem; font-family: monospace; font-weight: 700; color: ${validation.malformed_rows > 0 ? '#f87171' : '#94a3b8'};">${validation.malformed_rows}</div>
                <div style="font-size: 0.72rem; color: #94a3b8; text-transform: uppercase;">Malformed Rows</div>
            </div>
            <div style="background: var(--bg-inset); border: 1px solid var(--border-color); padding: 10px; border-radius: 4px; text-align: center;">
                <div style="font-size: 1.4rem; font-family: monospace; font-weight: 700; color: ${validation.duplicate_rows > 0 ? '#fbbf24' : '#94a3b8'};">${validation.duplicate_rows}</div>
                <div style="font-size: 0.72rem; color: #94a3b8; text-transform: uppercase;">Duplicate Rows</div>
            </div>
            <div style="background: var(--bg-inset); border: 1px solid var(--border-color); padding: 10px; border-radius: 4px; text-align: center;">
                <div style="font-size: 1.4rem; font-family: monospace; font-weight: 700; color: #a78bfa;">${baseline.normal_user_baseline_failure_rate.toFixed(1)}%</div>
                <div style="font-size: 0.72rem; color: #94a3b8; text-transform: uppercase;">Normal User Baseline</div>
            </div>
        </div>

        ${hasErrors ? `
            <div style="background: #18182b; border: 1px solid #312e81; border-radius: 4px; padding: 12px; margin-top: 10px;">
                <strong style="color: #c7d2fe; font-size: 0.85rem; display: block; margin-bottom: 6px;">
                    Parser Data Quality & Sanitation Notice (${validation.validation_errors.length} finding(s)):
                </strong>
                <ul style="font-size: 0.8rem; color: #e0e7ff; margin-left: 20px; line-height: 1.4;">
                    ${errList.map(e => `<li>Line ${e.line_number}: [${e.error_type}] ${e.message} ${e.raw_content ? `<code style="color:#a5f3fc; font-size:0.75rem;">${e.raw_content}</code>` : ''}</li>`).join("")}
                    ${validation.validation_errors.length > 8 ? `<li>...and ${validation.validation_errors.length - 8} more malformed rows safely sanitized.</li>` : ''}
                </ul>
            </div>
        ` : '<div style="color: #34d399; font-size: 0.82rem;">✓ Zero CSV parsing anomalies detected. Clean dataset.</div>'}
    `;
}

// Timeline Filters & Search
function initTimelineFilters() {
    const filterSev = document.getElementById("timelineFilterSeverity");
    const filterRes = document.getElementById("timelineFilterResult");
    const filterType = document.getElementById("timelineFilterType");
    const filterSearch = document.getElementById("timelineFilterSearch");

    const apply = () => {
        appState.timelineFilters.severity = filterSev ? filterSev.value : "ALL";
        appState.timelineFilters.authResult = filterRes ? filterRes.value : "ALL";
        appState.timelineFilters.eventType = filterType ? filterType.value : "ALL";
        appState.timelineFilters.search = filterSearch ? filterSearch.value.trim() : "";
        if (appState.currentAnalysis) {
            SOCComponents.renderTimelineTable(appState.currentAnalysis.timeline, appState.timelineFilters);
        }
    };

    if (filterSev) filterSev.addEventListener("change", apply);
    if (filterRes) filterRes.addEventListener("change", apply);
    if (filterType) filterType.addEventListener("change", apply);
    if (filterSearch) filterSearch.addEventListener("input", apply);
}

// Incident Report Actions
function initReportExportHandlers() {
    const btnMd = document.getElementById("btnExportMarkdown");
    const btnHtml = document.getElementById("btnExportHtml");
    const btnJson = document.getElementById("btnExportJson");
    const analystInput = document.getElementById("analystNameInput");

    const getAnalyst = () => (analystInput && analystInput.value.trim()) || "SOC Lead Analyst";

    if (btnMd) {
        btnMd.addEventListener("click", () => {
            window.location.href = `/api/reports/export/markdown?analyst_name=${encodeURIComponent(getAnalyst())}`;
            SOCComponents.showToast("Downloading Incident Report Markdown...", "info");
        });
    }

    if (btnHtml) {
        btnHtml.addEventListener("click", () => {
            window.open(`/api/reports/export/html?analyst_name=${encodeURIComponent(getAnalyst())}`, "_blank");
            SOCComponents.showToast("Opening Printable SOC Incident Report...", "info");
        });
    }

    if (btnJson) {
        btnJson.addEventListener("click", async () => {
            try {
                const res = await fetch(`/api/reports/generate?analyst_name=${encodeURIComponent(getAnalyst())}`);
                const data = await res.json();
                const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
                const url = URL.createObjectURL(blob);
                const a = document.createElement("a");
                a.href = url;
                a.download = `Incident_Report_${data.report_id}.json`;
                document.body.appendChild(a);
                a.click();
                a.remove();
                SOCComponents.showToast("Downloaded Incident Report JSON", "success");
            } catch (err) {
                SOCComponents.showToast("Failed to export JSON report", "error");
            }
        });
    }
}

// =========================================================================
// TASK-3: SECURITY LOG INVESTIGATION MODULE
// =========================================================================

function escapeHtml(str) {
    if (str === null || str === undefined) return "";
    return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}

let task3DataCache = null;

async function initTask3Investigation() {
    try {
        const res = await fetch("/api/task3/investigation");
        if (!res.ok) throw new Error("Failed to load Task-3 investigation payload");
        task3DataCache = await res.json();
        renderTask3Investigation(task3DataCache);
    } catch (err) {
        console.error("Task-3 initialization error:", err);
    }
}

function renderTask3Investigation(data) {
    if (!data) return;

    // Render Section 1: Normalization Table
    const normTbody = document.getElementById("t3NormalizationTableBody");
    if (normTbody && data.events) {
        normTbody.innerHTML = data.events.map(e => {
            const resClass = e.canonical_result === "SUCCESS" ? "badge-success" : (e.canonical_result === "BLOCKED" ? "badge-locked" : "badge-failure");
            return `
                <tr>
                    <td><strong style="color: #38bdf8; font-family: monospace;">${escapeHtml(e.event_id)}</strong></td>
                    <td>
                        <div style="font-size: 0.85rem; color: #f1f5f9; font-family: monospace;">${escapeHtml(e.normalized_timestamp)}</div>
                        <div style="font-size: 0.72rem; color: #64748b; font-family: monospace;">Raw: ${escapeHtml(e.raw_timestamp)}</div>
                    </td>
                    <td>
                        <div style="font-family: monospace; font-size: 0.85rem; color: #38bdf8;">${escapeHtml(e.source_ip)}</div>
                        <div style="font-size: 0.72rem; color: #94a3b8;">${escapeHtml(e.ip_classification)}</div>
                    </td>
                    <td><span class="user-pill" style="font-size: 0.8rem;">👤 ${escapeHtml(e.user_id)}</span></td>
                    <td>
                        <div style="font-size: 0.8rem; font-weight: 600; color: #cbd5e1;">${escapeHtml(e.canonical_action)}</div>
                        <div style="font-size: 0.72rem; color: #64748b;">Raw: ${escapeHtml(e.raw_event)}</div>
                    </td>
                    <td>
                        <span class="badge ${resClass}" style="font-size: 0.75rem;">${escapeHtml(e.canonical_result)}</span>
                    </td>
                    <td>
                        <span style="font-size: 0.8rem; color: #cbd5e1;">${escapeHtml(e.device_category)}</span>
                        <div style="font-size: 0.72rem; color: #64748b;">raw: ${escapeHtml(e.device)}</div>
                    </td>
                </tr>
            `;
        }).join("");
    }

    // Render Section 2: Detection Rules Cards
    const rulesContainer = document.getElementById("t3DetectionRulesContainer");
    if (rulesContainer && data.detection_rules) {
        rulesContainer.innerHTML = data.detection_rules.map(r => {
            const sevColor = r.severity === "CRITICAL" ? "#ef4444" : (r.severity === "HIGH" ? "#f97316" : "#fbbf24");
            const sevBadge = r.severity === "CRITICAL" ? "badge-critical" : (r.severity === "HIGH" ? "badge-high" : "badge-medium");
            return `
                <div class="content-card" style="margin-bottom: 0; border-color: ${sevColor}44; background: #0b1220;">
                    <div style="display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 8px;">
                        <div>
                            <span class="badge ${sevBadge}" style="font-size: 0.75rem; margin-bottom: 4px;">${escapeHtml(r.severity)}</span>
                            <h3 style="color: #f8fafc; font-size: 1.05rem; margin: 4px 0 2px 0;">${escapeHtml(r.rule_id)}: ${escapeHtml(r.name)}</h3>
                            <div style="font-size: 0.78rem; color: #94a3b8; font-family: monospace;">MITRE ATT&CK: ${escapeHtml(r.mitre_id)}</div>
                        </div>
                        <span class="badge badge-info" style="font-size: 0.72rem; background: rgba(16,185,129,0.15); color: #34d399;">MATCHED IN LOG</span>
                    </div>

                    <p style="font-size: 0.84rem; color: #cbd5e1; margin-bottom: 10px; line-height: 1.4;">${escapeHtml(r.description)}</p>

                    <div style="background: #060a12; border: 1px solid #1e293b; border-radius: 4px; padding: 8px 12px; margin-bottom: 10px;">
                        <span style="display: block; font-size: 0.7rem; color: #64748b; text-transform: uppercase; font-weight: 700;">Detection Logic Condition:</span>
                        <code style="font-size: 0.78rem; color: #a5f3fc; word-break: break-all;">${escapeHtml(r.logic_condition)}</code>
                    </div>

                    <div style="background: rgba(239, 68, 68, 0.08); border-left: 3px solid ${sevColor}; padding: 8px 12px; border-radius: 0 4px 4px 0; font-size: 0.8rem; color: #fed7aa; margin-bottom: 8px;">
                        <strong style="color: ${sevColor};">Evidence Match:</strong> ${escapeHtml(r.evidence_match)}
                    </div>

                    <div style="font-size: 0.78rem; color: #94a3b8;">
                        <strong style="color: #cbd5e1;">Defensive Action:</strong> ${escapeHtml(r.recommended_action)}
                    </div>
                </div>
            `;
        }).join("");
    }

    // Render Section 3: Chronological Forensic Timeline (Strict Separation of Evidence vs Assumption)
    const timeTbody = document.getElementById("t3TimelineTableBody");
    if (timeTbody && data.events) {
        timeTbody.innerHTML = data.events.map(e => {
            const resClass = e.canonical_result === "SUCCESS" ? "badge-success" : (e.canonical_result === "BLOCKED" ? "badge-locked" : "badge-failure");
            const ruleBadges = (e.triggered_rules || []).map(r => `<span class="badge badge-info" style="font-size: 0.68rem; margin: 2px 2px 0 0; background: rgba(56,189,248,0.15); color: #38bdf8;">${escapeHtml(r)}</span>`).join("");
            const isAnomaly = e.triggered_rules.includes("RULE-ANOMALY-01");
            const rowBorder = isAnomaly ? "border-left: 4px solid #ef4444;" : "";

            return `
                <tr style="${rowBorder}">
                    <td><strong style="color: #38bdf8; font-family: monospace; font-size: 0.82rem;">${escapeHtml(e.event_id)}</strong></td>
                    <td style="font-family: monospace; font-size: 0.82rem; color: #f8fafc;">${escapeHtml(e.normalized_timestamp)}</td>
                    <td>
                        <div style="font-weight: 600; color: #e2e8f0; font-size: 0.82rem;">${escapeHtml(e.user_id)}</div>
                        <div style="font-family: monospace; font-size: 0.75rem; color: #38bdf8;">${escapeHtml(e.source_ip)}</div>
                        <div style="font-size: 0.7rem; color: #64748b;">${escapeHtml(e.device_category)}</div>
                    </td>
                    <td>
                        <span class="badge ${resClass}" style="font-size: 0.72rem;">${escapeHtml(e.canonical_result)}</span>
                        <div style="font-size: 0.7rem; color: #94a3b8; margin-top: 2px;">${escapeHtml(e.canonical_action)}</div>
                    </td>
                    <td>
                        <div style="background: rgba(6, 182, 212, 0.08); border-left: 3px solid #06b6d4; padding: 8px 10px; border-radius: 0 4px 4px 0; font-size: 0.82rem; color: #cffafe; line-height: 1.4;">
                            ${escapeHtml(e.evidence)}
                        </div>
                    </td>
                    <td>
                        <div style="background: rgba(245, 158, 11, 0.08); border-left: 3px solid #f59e0b; padding: 8px 10px; border-radius: 0 4px 4px 0; font-size: 0.82rem; color: #fef3c7; line-height: 1.4;">
                            ${escapeHtml(e.assumption)}
                        </div>
                    </td>
                    <td>
                        <div>${ruleBadges}</div>
                    </td>
                </tr>
            `;
        }).join("");
    }

    // Render Section 4A: Containment Controls
    const contContainer = document.getElementById("t3ContainmentContainer");
    if (contContainer && data.recommendations && data.recommendations.containment_controls) {
        contContainer.innerHTML = data.recommendations.containment_controls.map(c => `
            <div style="background: #090e1a; border: 1px solid #1e293b; border-left: 4px solid #ef4444; border-radius: 4px; padding: 14px;">
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                    <strong style="color: #f87171; font-size: 0.95rem;">${escapeHtml(c.id)}: ${escapeHtml(c.title)}</strong>
                    <span class="badge badge-critical" style="font-size: 0.7rem;">${escapeHtml(c.priority)}</span>
                </div>
                <div style="font-size: 0.8rem; color: #94a3b8; margin-bottom: 8px;"><strong>Target:</strong> <code style="color: #38bdf8;">${escapeHtml(c.target)}</code></div>
                <p style="font-size: 0.84rem; color: #cbd5e1; line-height: 1.5; margin-bottom: 8px; white-space: pre-line;">${escapeHtml(c.action)}</p>
                <div style="background: rgba(16, 185, 129, 0.08); padding: 8px 12px; border-radius: 4px; font-size: 0.78rem; color: #a7f3d0;">
                    <strong>Defensive Verification:</strong> ${escapeHtml(c.verification)}
                </div>
            </div>
        `).join("");
    }

    // Render Section 4B: Logging Controls
    const logContainer = document.getElementById("t3LoggingContainer");
    if (logContainer && data.recommendations && data.recommendations.improved_logging_controls) {
        logContainer.innerHTML = data.recommendations.improved_logging_controls.map(l => `
            <div style="background: #090e1a; border: 1px solid #1e293b; border-left: 4px solid #38bdf8; border-radius: 4px; padding: 14px;">
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                    <strong style="color: #38bdf8; font-size: 0.95rem;">${escapeHtml(l.id)}: ${escapeHtml(l.title)}</strong>
                    <span class="badge badge-info" style="font-size: 0.7rem;">${escapeHtml(l.priority)}</span>
                </div>
                <p style="font-size: 0.84rem; color: #cbd5e1; line-height: 1.5; margin-bottom: 8px;">${escapeHtml(l.action)}</p>
                <div style="background: rgba(56, 189, 248, 0.08); padding: 8px 12px; border-radius: 4px; font-size: 0.78rem; color: #bae6fd;">
                    <strong>Implementation Verification:</strong> ${escapeHtml(l.verification)}
                </div>
            </div>
        `).join("");
    }
}
