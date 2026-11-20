from fastapi import APIRouter, HTTPException, Response
from fastapi.responses import HTMLResponse, PlainTextResponse
from app.config import state
from app.core.report_generator import generate_incident_report, format_report_markdown
from app.models.schemas import IncidentReport

router = APIRouter(prefix="/api/reports", tags=["Incident Reports"])

@router.get("/generate", response_model=IncidentReport)
async def generate_report(analyst_name: str = "SOC Defensive Engineer"):
    if not state.current_analysis:
        raise HTTPException(status_code=400, detail="No active analysis dataset loaded. Please upload or load a log file first.")

    report = generate_incident_report(
        baseline=state.current_analysis.baseline,
        clusters=state.current_analysis.attack_clusters,
        recommendations=state.current_analysis.recommendations,
        threat_models=state.current_analysis.threat_models,
        analyst_name=analyst_name
    )
    return report

@router.get("/export/markdown", response_class=PlainTextResponse)
async def export_report_markdown(analyst_name: str = "SOC Defensive Engineer"):
    if not state.current_analysis:
        raise HTTPException(status_code=400, detail="No active analysis dataset loaded.")
    report = generate_incident_report(
        baseline=state.current_analysis.baseline,
        clusters=state.current_analysis.attack_clusters,
        recommendations=state.current_analysis.recommendations,
        threat_models=state.current_analysis.threat_models,
        analyst_name=analyst_name
    )
    md_content = format_report_markdown(report)
    return PlainTextResponse(
        content=md_content,
        headers={"Content-Disposition": f"attachment; filename=Incident_Report_{report.report_id}.md"}
    )

@router.get("/export/html", response_class=HTMLResponse)
async def export_report_html(analyst_name: str = "SOC Defensive Engineer"):
    if not state.current_analysis:
        raise HTTPException(status_code=400, detail="No active analysis dataset loaded.")
    report = generate_incident_report(
        baseline=state.current_analysis.baseline,
        clusters=state.current_analysis.attack_clusters,
        recommendations=state.current_analysis.recommendations,
        threat_models=state.current_analysis.threat_models,
        analyst_name=analyst_name
    )

    findings_html = ""
    for f in report.findings:
        sev_color = {
            "CRITICAL": "#ef4444",
            "HIGH": "#f97316",
            "MEDIUM": "#eab308",
            "LOW": "#3b82f6",
            "INFO": "#10b981"
        }.get(f.severity.upper(), "#94a3b8")

        findings_html += f"""
        <div class="finding-card" style="border-left: 4px solid {sev_color}; margin-bottom: 24px; padding: 16px 20px; background: #131b2e; border-radius: 6px;">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px;">
                <h3 style="margin: 0; color: #f8fafc; font-size: 1.15rem;">{f.finding_id}: {f.title}</h3>
                <span style="background: {sev_color}22; color: {sev_color}; border: 1px solid {sev_color}55; padding: 4px 10px; border-radius: 4px; font-weight: 700; font-size: 0.85rem;">{f.severity}</span>
            </div>
            <p><strong>Affected Component:</strong> <code style="color: #38bdf8;">{f.affected_component}</code></p>
            <div style="background: #090d16; border: 1px solid #1e293b; border-radius: 4px; padding: 12px; margin: 12px 0;">
                <strong style="color: #94a3b8; font-size: 0.85rem; text-transform: uppercase;">Technical Evidence:</strong>
                <pre style="color: #a5f3fc; margin: 6px 0 0 0; white-space: pre-wrap; font-family: monospace; font-size: 0.88rem;">{f.evidence}</pre>
            </div>
            <p><strong>Impact:</strong> {f.impact}</p>
            <p><strong>Reproducible Defensive Verification Steps:</strong></p>
            <pre style="background: #090d16; color: #cbd5e1; padding: 10px; border-radius: 4px; font-size: 0.85rem; white-space: pre-wrap;">{f.reproducible_verification_steps}</pre>
            <p><strong>Recommended Remediation:</strong></p>
            <pre style="background: #090d16; color: #86efac; padding: 10px; border-radius: 4px; font-size: 0.85rem; white-space: pre-wrap;">{f.recommended_remediation}</pre>
            <div style="background: #042f2e; border: 1px solid #0d9488; border-radius: 4px; padding: 10px; margin-top: 10px; color: #5eead4;">
                <strong>Retest Result:</strong> {f.retest_result}
            </div>
        </div>
        """

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>{report.title} - {report.report_id}</title>
    <style>
        body {{
            background-color: #0b0f19;
            color: #e2e8f0;
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
            line-height: 1.6;
            margin: 0;
            padding: 40px;
        }}
        .report-container {{
            max-width: 900px;
            margin: 0 auto;
            background: #0f172a;
            border: 1px solid #1e293b;
            border-radius: 10px;
            padding: 40px;
            box-shadow: 0 10px 25px rgba(0,0,0,0.5);
        }}
        h1 {{ color: #38bdf8; margin-top: 0; border-bottom: 2px solid #1e293b; padding-bottom: 16px; }}
        h2 {{ color: #34d399; margin-top: 32px; border-bottom: 1px solid #1e293b; padding-bottom: 8px; }}
        .header-meta {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 16px;
            background: #131d33;
            padding: 16px;
            border-radius: 6px;
            margin-bottom: 24px;
        }}
        .meta-item label {{ display: block; font-size: 0.75rem; text-transform: uppercase; color: #94a3b8; font-weight: 700; }}
        .meta-item span {{ font-size: 1rem; color: #f1f5f9; font-weight: 600; font-family: monospace; }}
        .auth-banner {{
            background: #1e1b4b;
            border-left: 4px solid #818cf8;
            padding: 16px;
            border-radius: 4px;
            margin: 24px 0;
            font-size: 0.9rem;
            color: #c7d2fe;
        }}
        .metric-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
            gap: 12px;
            margin: 20px 0;
        }}
        .metric-box {{
            background: #162036;
            border: 1px solid #1e293b;
            padding: 14px;
            border-radius: 6px;
            text-align: center;
        }}
        .metric-val {{ font-size: 1.5rem; font-weight: 700; color: #38bdf8; font-family: monospace; }}
        .metric-lbl {{ font-size: 0.75rem; color: #94a3b8; text-transform: uppercase; margin-top: 4px; }}
        @media print {{
            body {{ background: #fff; color: #000; padding: 0; }}
            .report-container {{ border: none; box-shadow: none; padding: 20px; }}
            .finding-card {{ background: #f8fafc; border: 1px solid #e2e8f0; color: #000; }}
            pre {{ background: #f1f5f9 !important; color: #000 !important; }}
        }}
    </style>
</head>
<body>
    <div class="report-container">
        <h1>{report.title}</h1>
        <div class="header-meta">
            <div class="meta-item"><label>Report ID</label><span>{report.report_id}</span></div>
            <div class="meta-item"><label>Date Generated</label><span>{report.generated_at}</span></div>
            <div class="meta-item"><label>Lead Analyst</label><span>{report.analyst_name}</span></div>
            <div class="meta-item"><label>Status</label><span style="color: #34d399;">{report.status}</span></div>
        </div>

        <div class="auth-banner">
            <strong>Authorization & Compliance Confirmation:</strong><br>
            {report.authorization_statement}
        </div>

        <h2>Executive Summary</h2>
        <p>{report.executive_summary}</p>

        <h2>Scope & Methodology</h2>
        <p><strong>Scope:</strong> {report.scope}</p>
        <p><strong>Methodology:</strong> {report.methodology}</p>

        <h2>Authentication Baseline Telemetry</h2>
        <div class="metric-grid">
            <div class="metric-box"><div class="metric-val">{report.metrics_summary.total_attempts}</div><div class="metric-lbl">Total Attempts</div></div>
            <div class="metric-box"><div class="metric-val" style="color: #34d399;">{report.metrics_summary.successful_attempts}</div><div class="metric-lbl">Successful</div></div>
            <div class="metric-box"><div class="metric-val" style="color: #f87171;">{report.metrics_summary.failed_attempts}</div><div class="metric-lbl">Failed ({report.metrics_summary.failure_rate_percent}%)</div></div>
            <div class="metric-box"><div class="metric-val">{report.metrics_summary.unique_source_ips}</div><div class="metric-lbl">Source IPs</div></div>
            <div class="metric-box"><div class="metric-val">{report.metrics_summary.unique_targeted_users}</div><div class="metric-lbl">Target Accounts</div></div>
            <div class="metric-box"><div class="metric-val" style="color: #fbbf24;">{report.metrics_summary.off_hours_attempts}</div><div class="metric-lbl">Off-Hours</div></div>
        </div>

        <h2>Detailed Security Findings & Technical Evidence</h2>
        {findings_html}

        <div style="text-align: center; margin-top: 40px; border-top: 1px solid #1e293b; padding-top: 20px; font-size: 0.8rem; color: #64748b;">
            CONFIDENTIAL - FOR DEFENSIVE SECURITY ANALYSIS & EDUCATIONAL REMEDIATION ONLY<br>
            EdVyro Cybersecurity Internship Lab
        </div>
    </div>
</body>
</html>
"""
    return HTMLResponse(content=html)
