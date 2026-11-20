/**
 * Reusable SOC UI Components and Table Handlers
 */

const SOCComponents = {
    showToast(message, type = "info") {
        let container = document.getElementById("toastContainer");
        if (!container) {
            container = document.createElement("div");
            container.id = "toastContainer";
            container.className = "toast-container";
            document.body.appendChild(container);
        }

        const toast = document.createElement("div");
        toast.className = `toast ${type}`;
        const icons = {
            success: "✓",
            error: "✕",
            info: "ℹ"
        };
        toast.innerHTML = `<span style="font-weight: bold;">${icons[type] || "•"}</span> <span>${message}</span>`;
        container.appendChild(toast);

        setTimeout(() => {
            toast.style.opacity = "0";
            toast.style.transition = "opacity 0.3s";
            setTimeout(() => toast.remove(), 300);
        }, 4000);
    },

    renderTimelineTable(timelineItems, filters = {}) {
        const tbody = document.getElementById("timelineTableBody");
        if (!tbody) return;

        // Apply filters
        let filtered = timelineItems.filter(item => {
            if (filters.severity && filters.severity !== "ALL" && item.severity !== filters.severity) return false;
            if (filters.authResult && filters.authResult !== "ALL" && item.auth_result !== filters.authResult) return false;
            if (filters.eventType && filters.eventType !== "ALL" && item.event_type !== filters.eventType) return false;
            if (filters.search) {
                const q = filters.search.toLowerCase();
                const match = item.source_ip.toLowerCase().includes(q) ||
                              item.username.toLowerCase().includes(q) ||
                              item.investigation_notes.toLowerCase().includes(q) ||
                              item.event_type.toLowerCase().includes(q);
                if (!match) return false;
            }
            return true;
        });

        // Update count badge
        const countBadge = document.getElementById("timelineFilteredCount");
        if (countBadge) {
            countBadge.innerText = `${filtered.length} of ${timelineItems.length} events`;
        }

        if (filtered.length === 0) {
            tbody.innerHTML = `<tr><td colspan="7" style="text-align: center; padding: 24px; color: var(--text-muted);">No timeline events match the selected filters.</td></tr>`;
            return;
        }

        // Limit display to 150 items for rapid UI rendering with pagination notice
        const displayLimit = 150;
        const toDisplay = filtered.slice(0, displayLimit);

        tbody.innerHTML = toDisplay.map(item => {
            const sevBadgeClass = `badge-${item.severity.toLowerCase()}`;
            const resBadgeClass = item.auth_result === "SUCCESS" ? "badge-success" : (item.auth_result === "LOCKED" ? "badge-locked" : "badge-failure");

            return `
                <tr>
                    <td><code>${item.timestamp}</code></td>
                    <td><code>${item.source_ip}</code></td>
                    <td><strong style="color: #f1f5f9;">${item.username}</strong></td>
                    <td><span class="badge" style="background:#1e293b; color:#94a3b8;">${item.event_type}</span></td>
                    <td><span class="badge ${resBadgeClass}">${item.auth_result}</span></td>
                    <td style="text-align: center; font-family: monospace; font-weight: 700;">${item.repeated_attempts}</td>
                    <td><span class="badge ${sevBadgeClass}">${item.severity}</span></td>
                    <td style="font-size: 0.82rem; color: #cbd5e1; max-width: 320px;">
                        ${item.investigation_notes}
                        ${item.correlation_id ? `<br><small style="color: var(--accent-cyan); font-family: monospace;">Ref: ${item.correlation_id}</small>` : ''}
                    </td>
                </tr>
            `;
        }).join("");
    },

    renderThreatModelCards(threatModels) {
        const container = document.getElementById("threatModelList");
        if (!container) return;

        if (!threatModels || threatModels.length === 0) {
            container.innerHTML = `<div style="text-align: center; padding: 40px; color: #64748b;">No threat models loaded.</div>`;
            return;
        }

        container.innerHTML = threatModels.map(tm => {
            const cvssBadge = tm.cvss_score >= 8.0 ? 'badge-critical' : (tm.cvss_score >= 6.0 ? 'badge-high' : 'badge-medium');
            return `
                <div class="threat-box">
                    <div class="threat-header">
                        <div>
                            <h3 style="color: #f8fafc; font-size: 1.15rem; margin-bottom: 4px;">${tm.id}: ${tm.category}</h3>
                            <span class="badge ${cvssBadge}">CVSS Base Score: ${tm.cvss_score.toFixed(1)}</span>
                        </div>
                    </div>
                    <div class="threat-grid-6">
                        <div class="threat-section">
                            <div class="threat-label">1. Asset and Owner</div>
                            <div class="threat-content">${tm.asset_and_owner}</div>
                        </div>
                        <div class="threat-section">
                            <div class="threat-label">2. Trust Boundary and Entry Point</div>
                            <div class="threat-content"><code>${tm.trust_boundary_and_entry_point}</code></div>
                        </div>
                        <div class="threat-section">
                            <div class="threat-label">3. Threat Scenario and Precondition</div>
                            <div class="threat-content">${tm.threat_scenario_and_precondition}</div>
                        </div>
                        <div class="threat-section">
                            <div class="threat-label">4. Existing Control and Evidence</div>
                            <div class="threat-content">${tm.existing_control_and_evidence}</div>
                        </div>
                        <div class="threat-section">
                            <div class="threat-label">5. Risk Rating with Rationale</div>
                            <div class="threat-content">${tm.risk_rating_with_rationale}</div>
                        </div>
                        <div class="threat-section" style="border-color: rgba(16, 185, 129, 0.4); background: rgba(16, 185, 129, 0.05);">
                            <div class="threat-label" style="color: var(--accent-emerald);">6. Recommended Mitigation & Verification Step</div>
                            <div class="threat-content" style="color: #a7f3d0;">${tm.recommended_mitigation_and_verification_step}</div>
                        </div>
                    </div>
                </div>
            `;
        }).join("");
    },

    renderRecommendations(recs) {
        const container = document.getElementById("recommendationsList");
        if (!container) return;

        if (!recs || recs.length === 0) {
            container.innerHTML = `<div style="text-align: center; padding: 40px; color: #64748b;">No recommendations available.</div>`;
            return;
        }

        container.innerHTML = recs.map(r => {
            const prioBadge = r.implementation_priority === "CRITICAL" ? "badge-critical" : (r.implementation_priority === "HIGH" ? "badge-high" : "badge-medium");
            return `
                <div class="rec-box">
                    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; border-bottom: 1px solid var(--border-color); padding-bottom: 10px;">
                        <div>
                            <h3 style="color: #f8fafc; font-size: 1.1rem; margin-bottom: 4px;">${r.id}: ${r.title}</h3>
                            <span style="font-size: 0.75rem; color: #94a3b8; font-family: monospace; text-transform: uppercase;">CATEGORY: ${r.category}</span>
                        </div>
                        <span class="badge ${prioBadge}">Priority: ${r.implementation_priority}</span>
                    </div>

                    <div class="rec-pill-grid">
                        <div class="evidence-block">
                            <strong style="color: #fbbf24; font-size: 0.8rem; text-transform: uppercase; display: flex; align-items: center; gap: 6px; margin-bottom: 6px;">
                                <span>🔍</span> Observed Evidence (Factual Telemetry)
                            </strong>
                            <p style="font-size: 0.85rem; color: #fde68a; line-height: 1.4;">${r.observed_evidence}</p>
                        </div>
                        <div class="risk-block">
                            <strong style="color: #f87171; font-size: 0.8rem; text-transform: uppercase; display: flex; align-items: center; gap: 6px; margin-bottom: 6px;">
                                <span>⚠️</span> Inferred Security Risk
                            </strong>
                            <p style="font-size: 0.85rem; color: #fca5a5; line-height: 1.4;">${r.inferred_risk}</p>
                        </div>
                    </div>

                    <div class="action-block">
                        <strong style="color: #34d399; font-size: 0.8rem; text-transform: uppercase; display: block; margin-bottom: 6px;">
                            🛡️ Recommended Defensive Remediation
                        </strong>
                        <div style="font-size: 0.88rem; color: #e2e8f0; white-space: pre-line; line-height: 1.5;">${r.recommended_action}</div>
                    </div>

                    <div style="margin-top: 14px; background: #090e1a; border: 1px solid #1e293b; border-radius: 4px; padding: 12px;">
                        <span style="color: var(--accent-cyan); font-size: 0.75rem; font-weight: 700; text-transform: uppercase; display: block; margin-bottom: 4px;">
                            Technical Configuration Specification:
                        </span>
                        <code style="font-size: 0.82rem; color: #a5f3fc; display: block; white-space: pre-wrap;">${r.technical_specification}</code>
                    </div>

                    <div style="margin-top: 10px; font-size: 0.82rem; color: #94a3b8;">
                        <strong style="color: #cbd5e1;">Defensive Verification Method:</strong> ${r.verification_step || r.verification_method}
                    </div>
                </div>
            `;
        }).join("");
    },

    renderMistakeVsAttackCards(evaluations) {
        const container = document.getElementById("mistakeVsAttackList");
        if (!container) return;

        if (!evaluations || evaluations.length === 0) {
            container.innerHTML = `<div style="color: var(--text-muted); padding: 16px;">No repeated failure events requiring heuristic distinction.</div>`;
            return;
        }

        container.innerHTML = evaluations.map(ev => {
            const isMistake = ev.classification === "LIKELY_USER_MISTAKE";
            const borderCol = isMistake ? "var(--accent-emerald)" : "var(--accent-red)";
            const tagBadge = isMistake ? "badge-info" : "badge-critical";

            return `
                <div style="background: var(--bg-inset); border: 1px solid var(--border-color); border-left: 4px solid ${borderCol}; border-radius: 4px; padding: 12px; margin-bottom: 10px;">
                    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                        <div>
                            <strong style="color: #f8fafc; font-size: 0.95rem;">${ev.username}</strong>
                            <span style="font-family: monospace; font-size: 0.8rem; color: #94a3b8; margin-left: 8px;">IP: ${ev.source_ip}</span>
                        </div>
                        <span class="badge ${tagBadge}">${ev.classification.replace(/_/g, ' ')}</span>
                    </div>
                    <div style="font-size: 0.84rem; color: #cbd5e1; margin-bottom: 4px;">
                        ${ev.reasoning}
                    </div>
                    <div style="display: flex; gap: 16px; font-size: 0.75rem; color: #64748b; font-family: monospace;">
                        <span>Failures: <strong style="color: ${isMistake ? '#34d399' : '#f87171'}">${ev.failure_count}</strong></span>
                        <span>Resolved by Success: <strong style="color: ${ev.resolved_by_success ? '#34d399' : '#f87171'}">${ev.resolved_by_success ? "YES" : "NO"}</strong></span>
                        <span>Span: ${ev.time_span_seconds}s</span>
                        <span>Confidence: ${ev.confidence}</span>
                    </div>
                </div>
            `;
        }).join("");
    }
};
