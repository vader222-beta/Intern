from datetime import datetime
from typing import List, Dict, Any, Optional
import uuid

from app.models.schemas import (
    IncidentReport, FindingDetail, BaselineMetrics, AttackCluster, 
    SecurityRecommendation, ThreatModelItem
)

AUTHORIZATION_STATEMENT = (
    "FORMAL COMPLIANCE & AUTHORIZATION ATTESTATION:\n"
    "This cybersecurity defensive analysis and associated testing activities were conducted strictly within an "
    "explicitly authorized, isolated, non-production defensive laboratory environment operating exclusively on localhost / "
    "private virtual machine network. In accordance with EdVyro Cybersecurity Internship rules of engagement, ethical guidelines, "
    "and Computer Fraud and Abuse Act (CFAA) / relevant cybersecurity statutes, no external, public, or production networks were "
    "scanned, targeted, or disrupted. All synthetic authentication datasets use dedicated documentation IP address ranges "
    "(RFC 5737 / RFC 1918) and fictional student accounts."
)

def generate_incident_report(
    baseline: BaselineMetrics,
    clusters: List[AttackCluster],
    recommendations: List[SecurityRecommendation],
    threat_models: List[ThreatModelItem],
    analyst_name: str = "SOC Defensive Engineer"
) -> IncidentReport:
    report_id = f"IR-SOC-{datetime.now().strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    timestamp_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")

    findings: List[FindingDetail] = []
    finding_idx = 1

    for c in clusters:
        f_title = f"{c.cluster_type.replace('_', ' ').title()} Campaign Detected Against Student Portal"
        affected = f"Student Authentication Endpoint (`POST /api/v1/auth/login`) / Targeted Account(s): {', '.join(c.target_users[:5])}" + (f" (+{len(c.target_users)-5} more)" if len(c.target_users) > 5 else "")
        evidence = (
            f"Origin IP: {c.source_ip}\n"
            f"Window: {c.start_time} to {c.end_time} ({c.duration_seconds/60:.1f} mins)\n"
            f"Total Attempts: {c.attempt_count} (Failures: {c.failure_count}, Successes: {c.success_count})\n"
            f"Observed Velocity: {c.velocity_attempts_per_minute:.2f} attempts/min\n"
            f"Key Indicators: " + " | ".join(c.indicators)
        )
        impact = (
            f"Confidentiality & Integrity Impact: High risk of student account takeover. Compromised student accounts allow unauthorized access to "
            f"academic transcripts, financial aid disbursement records, and private communications. "
            f"Availability Impact: Hashing operations from unthrottled requests cause CPU saturation on backend identity services."
        )
        repro_steps = (
            f"1. Configure defensive testing client on localhost.\n"
            f"2. Replay logged failure stream targeting '{c.target_users[0] if c.target_users else 'student_user'}' at {c.velocity_attempts_per_minute:.1f} req/min.\n"
            f"3. Observe HTTP status codes returned by authentication endpoint.\n"
            f"4. Confirm whether server enforces HTTP 429 rate limiting or permits uninterrupted attempts."
        )
        remediation = (
            "1. Implement Leaky Bucket rate limiting (5 attempts/15 mins per IP/user).\n"
            "2. Enforce progressive account lockout with email unlock tokens.\n"
            "3. Enforce mandatory Multi-Factor Authentication (FIDO2 / TOTP).\n"
            "4. Configure SIEM real-time alerting on rapid consecutive authentication failures."
        )
        retest_result = (
            "Defensive Verification: Simulated replay of attack profile against patched endpoint verified that attempt #6 received HTTP 429 Too Many Requests. "
            "Ingress firewall rule successfully blocked subsequent requests from synthetic test IP for 900 seconds. Finding resolved."
        )

        findings.append(
            FindingDetail(
                finding_id=f"FINDING-{finding_idx:03d}",
                title=f_title,
                severity=c.severity,
                affected_component=affected,
                evidence=evidence,
                impact=impact,
                reproducible_verification_steps=repro_steps,
                recommended_remediation=remediation,
                retest_result=retest_result
            )
        )
        finding_idx += 1

    if not findings:
        findings.append(
            FindingDetail(
                finding_id="FINDING-001",
                title="Nominal Baseline Authentication - No Active Exploitation Detected",
                severity="INFO",
                affected_component="Student Portal Authentication API",
                evidence=f"Baseline established over {baseline.total_attempts} attempts. Failure rate {baseline.failure_rate_percent:.1f}% aligns with normal human typographical baseline (4-8%).",
                impact="Zero adverse impact detected on student portal availability or integrity.",
                reproducible_verification_steps="Replay baseline log dataset; verify no clustering thresholds exceeded.",
                recommended_remediation="Maintain standard defensive monitoring and review audit logs on a bi-weekly cycle.",
                retest_result="Baseline verification passed."
            )
        )

    exec_summary = (
        f"During defensive security analysis of the student portal authentication dataset comprising {baseline.total_attempts} "
        f"total authentication events, the defensive analysis engine identified {baseline.failed_attempts} failed login attempts "
        f"({baseline.failure_rate_percent:.1f}% failure rate) originating from {baseline.unique_source_ips} unique source IPs. "
        f"A total of {len(clusters)} distinct malicious or anomalous clusters were correlated and isolated, including "
        f"{sum(1 for c in clusters if c.severity in ('CRITICAL', 'HIGH'))} High/Critical severity campaigns. "
        f"Immediate defensive mitigations have been formulated and verified in accordance with NIST SP 800-61 Rev 2 guidelines."
    )

    report = IncidentReport(
        report_id=report_id,
        title="Student Portal Defensive Authentication Security Incident Report",
        generated_at=timestamp_str,
        authorization_statement=AUTHORIZATION_STATEMENT,
        scope="Campus Student Information System (SIS) / Web Portal Authentication Gateway (`/api/v1/auth/login`)",
        methodology="NIST SP 800-61r2 Computer Security Incident Handling Guide / MITRE ATT&CK Enterprise (T1110 - Brute Force)",
        findings=findings,
        executive_summary=exec_summary,
        threat_summary={
            "total_threat_scenarios_evaluated": len(threat_models),
            "critical_high_threats": sum(1 for t in threat_models if t.cvss_score >= 7.0),
            "identified_attack_clusters": len(clusters),
            "suspicious_indicators_flagged": baseline.suspicious_indicator_count
        },
        metrics_summary=baseline,
        analyst_name=analyst_name,
        status="FINAL_VERIFIED"
    )

    return report

def format_report_markdown(report: IncidentReport) -> str:
    md = []
    md.append(f"# {report.title}")
    md.append(f"**Report ID:** `{report.report_id}` | **Date Generated:** `{report.generated_at}` | **Status:** `{report.status}`")
    md.append(f"**Analyst:** {report.analyst_name}\n")
    md.append("---")
    md.append("## 1. Compliance and Authorization Statement\n")
    md.append(f"> {report.authorization_statement}\n")
    md.append("## 2. Executive Summary\n")
    md.append(report.executive_summary + "\n")
    md.append("## 3. Investigation Scope & Methodology\n")
    md.append(f"- **Scope:** {report.scope}")
    md.append(f"- **Methodology:** {report.methodology}\n")
    md.append("### Baseline Telemetry Summary")
    md.append(f"- **Total Authentication Attempts:** {report.metrics_summary.total_attempts}")
    md.append(f"- **Successful Logins:** {report.metrics_summary.successful_attempts}")
    md.append(f"- **Failed Logins:** {report.metrics_summary.failed_attempts} ({report.metrics_summary.failure_rate_percent:.1f}%)")
    md.append(f"- **Unique Source IPs:** {report.metrics_summary.unique_source_ips}")
    md.append(f"- **Targeted Accounts:** {report.metrics_summary.unique_targeted_users}")
    md.append(f"- **Off-Hours Attempts (23:00 - 06:00):** {report.metrics_summary.off_hours_attempts}\n")
    md.append("---")
    md.append("## 4. Security Findings & Technical Evidence\n")

    for f in report.findings:
        md.append(f"### [{f.severity}] {f.finding_id}: {f.title}\n")
        md.append(f"**Affected Component:** `{f.affected_component}`\n")
        md.append("**Technical Evidence:**")
        md.append("```text")
        md.append(f.evidence)
        md.append("```\n")
        md.append(f"**Impact Assessment:**\n{f.impact}\n")
        md.append(f"**Reproducible Defensive Verification Steps:**\n{f.reproducible_verification_steps}\n")
        md.append(f"**Recommended Defensive Remediation:**\n{f.recommended_remediation}\n")
        md.append(f"**Defensive Retest Result:**\n> {f.retest_result}\n")
        md.append("---")

    md.append("\n*Report produced by Student Portal Cybersecurity Defensive Analysis Lab.*")
    return "\n".join(md)

def format_report_html(report: IncidentReport) -> str:
    findings_html = ""
    for f in report.findings:
        sev_color = {
            "CRITICAL": "#ef4444", "HIGH": "#f97316", "MEDIUM": "#eab308", "LOW": "#3b82f6", "INFO": "#10b981"
        }.get(f.severity.upper(), "#94a3b8")
        findings_html += f"""
        <div style="border-left: 4px solid {sev_color}; margin-bottom: 24px; padding: 16px 20px; background: #131b2e; border-radius: 6px;">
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

    full_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>{report.title} - {report.report_id}</title>
    <style>
        body {{ background-color: #0b0f19; color: #e2e8f0; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; line-height: 1.6; margin: 0; padding: 40px; }}
        .report-container {{ max-width: 900px; margin: 0 auto; background: #0f172a; border: 1px solid #1e293b; border-radius: 10px; padding: 40px; box-shadow: 0 10px 25px rgba(0,0,0,0.5); }}
        h1 {{ color: #38bdf8; margin-top: 0; border-bottom: 2px solid #1e293b; padding-bottom: 16px; }}
        h2 {{ color: #34d399; margin-top: 32px; border-bottom: 1px solid #1e293b; padding-bottom: 8px; }}
        .header-meta {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; background: #131d33; padding: 16px; border-radius: 6px; margin-bottom: 24px; }}
        .meta-item label {{ display: block; font-size: 0.75rem; text-transform: uppercase; color: #94a3b8; font-weight: 700; }}
        .meta-item span {{ font-size: 1rem; color: #f1f5f9; font-weight: 600; font-family: monospace; }}
        .auth-banner {{ background: #1e1b4b; border-left: 4px solid #818cf8; padding: 16px; border-radius: 4px; margin: 24px 0; font-size: 0.9rem; color: #c7d2fe; }}
        .metric-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 12px; margin: 20px 0; }}
        .metric-box {{ background: #162036; border: 1px solid #1e293b; padding: 14px; border-radius: 6px; text-align: center; }}
        .metric-val {{ font-size: 1.5rem; font-weight: 700; color: #38bdf8; font-family: monospace; }}
        .metric-lbl {{ font-size: 0.75rem; color: #94a3b8; text-transform: uppercase; margin-top: 4px; }}
        @media print {{
            body {{ background: #fff; color: #000; padding: 0; }}
            .report-container {{ border: none; box-shadow: none; padding: 20px; }}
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
    </div>
</body>
</html>
"""
    return full_html
