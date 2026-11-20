/**
 * Interactive SVG Chart Rendering Engine for Cybersecurity SOC
 * Zero external CDN dependencies - 100% offline & local VM compatible.
 */

const SOCCharts = {
    renderTimeSeries(containerId, dataPoints) {
        const container = document.getElementById(containerId);
        if (!container) return;

        if (!dataPoints || dataPoints.length === 0) {
            container.innerHTML = `
                <div style="display: flex; height: 260px; align-items: center; justify-content: center; color: var(--text-muted);">
                    No time series telemetry available for current dataset.
                </div>`;
            return;
        }

        const width = container.clientWidth || 700;
        const height = 260;
        const padLeft = 45;
        const padRight = 20;
        const padTop = 25;
        const padBottom = 40;

        const chartW = width - padLeft - padRight;
        const chartH = height - padTop - padBottom;

        const maxVal = Math.max(...dataPoints.map(d => Math.max(d.total, d.failure, d.success, d.suspicious)), 5);

        // Helper coordinates
        const getX = (index) => padLeft + (index / Math.max(dataPoints.length - 1, 1)) * chartW;
        const getY = (val) => padTop + chartH - (val / maxVal) * chartH;

        // Build SVG paths
        let totalPath = "";
        let successPath = "";
        let failurePath = "";
        let suspiciousArea = "";

        dataPoints.forEach((d, i) => {
            const x = getX(i);
            const yTotal = getY(d.total);
            const ySucc = getY(d.success);
            const yFail = getY(d.failure);

            if (i === 0) {
                totalPath = `M ${x} ${yTotal}`;
                successPath = `M ${x} ${ySucc}`;
                failurePath = `M ${x} ${yFail}`;
                suspiciousArea = `M ${x} ${getY(0)}`;
            } else {
                totalPath += ` L ${x} ${yTotal}`;
                successPath += ` L ${x} ${ySucc}`;
                failurePath += ` L ${x} ${yFail}`;
            }
        });

        // Grid lines
        let gridLines = "";
        for (let step = 0; step <= 4; step++) {
            const v = Math.round((maxVal / 4) * step);
            const y = getY(v);
            gridLines += `
                <line x1="${padLeft}" y1="${y}" x2="${width - padRight}" y2="${y}" stroke="rgba(255,255,255,0.06)" stroke-dasharray="3,3" />
                <text x="${padLeft - 8}" y="${y + 4}" fill="#64748b" font-size="10" text-anchor="end" font-family="monospace">${v}</text>
            `;
        }

        // X-axis labels
        let xLabels = "";
        const labelInterval = Math.max(Math.floor(dataPoints.length / 6), 1);
        dataPoints.forEach((d, i) => {
            if (i % labelInterval === 0 || i === dataPoints.length - 1) {
                const x = getX(i);
                const shortLabel = d.time_bucket.split(" ")[1] || d.time_bucket;
                xLabels += `
                    <line x1="${x}" y1="${padTop + chartH}" x2="${x}" y2="${padTop + chartH + 5}" stroke="#334155" />
                    <text x="${x}" y="${padTop + chartH + 18}" fill="#94a3b8" font-size="10" text-anchor="middle" font-family="monospace">${shortLabel}</text>
                `;
            }
        });

        // Hover marker dots
        let markers = "";
        dataPoints.forEach((d, i) => {
            const x = getX(i);
            const yFail = getY(d.failure);
            const yTotal = getY(d.total);
            if (d.suspicious > 0) {
                markers += `
                    <circle cx="${x}" cy="${yFail}" r="5" fill="#ef4444" stroke="#000" stroke-width="1.5">
                        <title>${d.time_bucket} - Suspicious Burst: ${d.suspicious} failures</title>
                    </circle>
                `;
            }
        });

        const svg = `
            <svg class="svg-chart" viewBox="0 0 ${width} ${height}" preserveAspectRatio="none">
                <defs>
                    <linearGradient id="failGrad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stop-color="#ef4444" stop-opacity="0.3"/>
                        <stop offset="100%" stop-color="#ef4444" stop-opacity="0.0"/>
                    </linearGradient>
                </defs>
                ${gridLines}
                ${xLabels}
                
                <!-- Total Attempts Line (Cyan) -->
                <path d="${totalPath}" fill="none" stroke="#06b6d4" stroke-width="2.5" stroke-linejoin="round" />

                <!-- Success Line (Emerald) -->
                <path d="${successPath}" fill="none" stroke="#10b981" stroke-width="2" stroke-dasharray="4,2" />

                <!-- Failure Line (Red) -->
                <path d="${failurePath}" fill="none" stroke="#ef4444" stroke-width="2.5" />

                ${markers}
            </svg>
            <div style="display: flex; justify-content: center; gap: 20px; margin-top: 8px; font-size: 0.78rem;">
                <span style="color: #06b6d4; display: flex; align-items: center; gap: 5px;">
                    <span style="display:inline-block; width:12px; height:3px; background:#06b6d4;"></span> Total Attempts
                </span>
                <span style="color: #10b981; display: flex; align-items: center; gap: 5px;">
                    <span style="display:inline-block; width:12px; height:3px; background:#10b981; border-top:1px dashed #10b981;"></span> Successful Logins
                </span>
                <span style="color: #ef4444; display: flex; align-items: center; gap: 5px;">
                    <span style="display:inline-block; width:12px; height:3px; background:#ef4444;"></span> Failed Attempts
                </span>
                <span style="color: #f87171; display: flex; align-items: center; gap: 5px;">
                    <span style="display:inline-block; width:8px; height:8px; border-radius:50%; background:#ef4444;"></span> Suspicious Attack Bursts
                </span>
            </div>
        `;

        container.innerHTML = svg;
    },

    renderSeverityDonut(containerId, severityCounts) {
        const container = document.getElementById(containerId);
        if (!container) return;

        const total = (severityCounts.CRITICAL || 0) + (severityCounts.HIGH || 0) + 
                      (severityCounts.MEDIUM || 0) + (severityCounts.LOW || 0) + (severityCounts.INFO || 0);

        if (total === 0) {
            container.innerHTML = `<div style="text-align: center; padding: 40px; color: #64748b;">No events recorded.</div>`;
            return;
        }

        const items = [
            { label: "CRITICAL", count: severityCounts.CRITICAL || 0, color: "#ef4444" },
            { label: "HIGH", count: severityCounts.HIGH || 0, color: "#f97316" },
            { label: "MEDIUM", count: severityCounts.MEDIUM || 0, color: "#f59e0b" },
            { label: "LOW", count: severityCounts.LOW || 0, color: "#3b82f6" },
            { label: "INFO", count: severityCounts.INFO || 0, color: "#10b981" }
        ].filter(i => i.count > 0);

        // Compute SVG circle stroke-dasharray
        const radius = 70;
        const circumference = 2 * Math.PI * radius;
        let cumulativeAngle = 0;
        let arcsSvg = "";

        items.forEach(item => {
            const ratio = item.count / total;
            const dashLength = ratio * circumference;
            const spaceLength = circumference - dashLength;
            const offset = -cumulativeAngle;
            cumulativeAngle += dashLength;

            arcsSvg += `
                <circle cx="100" cy="100" r="${radius}" fill="none" stroke="${item.color}" stroke-width="22"
                        stroke-dasharray="${dashLength} ${spaceLength}" stroke-dashoffset="${offset}"
                        transform="rotate(-90 100 100)" style="transition: stroke-width 0.2s;">
                    <title>${item.label}: ${item.count} (${(ratio * 100).toFixed(1)}%)</title>
                </circle>
            `;
        });

        let legendHtml = items.map(i => `
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px; font-size: 0.8rem;">
                <span style="display: flex; align-items: center; gap: 8px;">
                    <span style="width: 10px; height: 10px; border-radius: 2px; background: ${i.color}; display: inline-block;"></span>
                    <span style="color: #cbd5e1; font-weight: 600;">${i.label}</span>
                </span>
                <span style="font-family: monospace; color: ${i.color}; font-weight: 700;">${i.count} (${((i.count / total) * 100).toFixed(0)}%)</span>
            </div>
        `).join("");

        container.innerHTML = `
            <div style="display: flex; align-items: center; gap: 20px; justify-content: space-around; flex-wrap: wrap;">
                <div style="position: relative; width: 170px; height: 170px;">
                    <svg viewBox="0 0 200 200" width="170" height="170">
                        <circle cx="100" cy="100" r="${radius}" fill="none" stroke="#1e293b" stroke-width="22" />
                        ${arcsSvg}
                    </svg>
                    <div style="position: absolute; top: 0; left: 0; width: 100%; height: 100%; display: flex; flex-direction: column; align-items: center; justify-content: center; pointer-events: none;">
                        <span style="font-size: 1.6rem; font-weight: 700; font-family: monospace; color: #f8fafc; line-height: 1;">${total}</span>
                        <span style="font-size: 0.7rem; color: #94a3b8; text-transform: uppercase; margin-top: 3px;">Events</span>
                    </div>
                </div>
                <div style="flex: 1; min-width: 150px;">
                    ${legendHtml}
                </div>
            </div>
        `;
    }
};
