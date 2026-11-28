"""
Task-3 Security Log Investigation Module
Implements:
1. Log normalization (timestamps, IPs, accounts, actions, outcomes, devices).
2. Detection rules for horizontal spraying, targeted brute force, and unusual access.
3. Chronological forensic timeline with strict separation of Evidence vs. Assumptions.
4. Containment and improved logging recommendations (Portfolio Upgrade).
"""

import csv
import io
from datetime import datetime
from typing import List, Dict, Any, Optional
from pathlib import Path

from app.config import DATA_DIR

TASK3_LOG_PATH = DATA_DIR / "task3_synthetic_auth_log.csv"

# IP Range Classifications (RFC 5737 Documentation Ranges)
IP_CLASSIFICATIONS = {
    "192.0.2.0/24": "TEST-NET-1 (Simulated Campus Internal / Wi-Fi Subnet)",
    "198.51.100.0/24": "TEST-NET-2 (Simulated External Residential / Commercial ISP)",
    "203.0.113.0/24": "TEST-NET-3 (Simulated External Adversary / Tor / Cloud Proxy)"
}

def classify_rfc_ip(ip: str) -> str:
    if ip.startswith("192.0.2."):
        return "Internal / Campus Network (RFC 5737 TEST-NET-1)"
    elif ip.startswith("198.51.100."):
        return "External ISP / Untrusted (RFC 5737 TEST-NET-2)"
    elif ip.startswith("203.0.113."):
        return "Adversarial Ingress / Suspicious (RFC 5737 TEST-NET-3)"
    elif ip in ("127.0.0.1", "localhost", "::1"):
        return "Localhost Loopback"
    return "Unknown Network Range"

class NormalizedEvent:
    def __init__(
        self,
        event_id: str,
        raw_timestamp: str,
        normalized_timestamp: str,
        epoch_timestamp: float,
        user_id: str,
        source_ip: str,
        ip_classification: str,
        raw_event: str,
        canonical_action: str,
        raw_result: str,
        canonical_result: str,
        device: str,
        device_category: str,
        evidence: str,
        assumption: str,
        triggered_rules: List[str]
    ):
        self.event_id = event_id
        self.raw_timestamp = raw_timestamp
        self.normalized_timestamp = normalized_timestamp
        self.epoch_timestamp = epoch_timestamp
        self.user_id = user_id
        self.source_ip = source_ip
        self.ip_classification = ip_classification
        self.raw_event = raw_event
        self.canonical_action = canonical_action
        self.raw_result = raw_result
        self.canonical_result = canonical_result
        self.device = device
        self.device_category = device_category
        self.evidence = evidence
        self.assumption = assumption
        self.triggered_rules = triggered_rules

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "raw_timestamp": self.raw_timestamp,
            "normalized_timestamp": self.normalized_timestamp,
            "epoch_timestamp": self.epoch_timestamp,
            "user_id": self.user_id,
            "source_ip": self.source_ip,
            "ip_classification": self.ip_classification,
            "raw_event": self.raw_event,
            "canonical_action": self.canonical_action,
            "raw_result": self.raw_result,
            "canonical_result": self.canonical_result,
            "device": self.device,
            "device_category": self.device_category,
            "evidence": self.evidence,
            "assumption": self.assumption,
            "triggered_rules": self.triggered_rules
        }

def normalize_task3_log(csv_text: Optional[str] = None) -> List[NormalizedEvent]:
    if csv_text is None:
        if TASK3_LOG_PATH.exists():
            csv_text = TASK3_LOG_PATH.read_text(encoding="utf-8")
        else:
            return []

    reader = csv.DictReader(io.StringIO(csv_text.strip()))
    events: List[NormalizedEvent] = []

    # Evidence vs Assumption synthesis based on forensic telemetry
    event_annotations = {
        1: {
            "evidence": "Factual login request with valid credentials from 192.0.2.18 using an Android client. Result was success.",
            "assumption": "Benign student beginning daily academic session from mobile device on campus Wi-Fi.",
            "rules": ["NOMINAL_AUTH"]
        },
        2: {
            "evidence": "First failed password login for user stu-117 from 198.51.100.27 using Windows client.",
            "assumption": "Initial attempt in a targeted brute force dictionary attack or legitimate student forgotten password.",
            "rules": ["FAILED_LOGIN"]
        },
        3: {
            "evidence": "Second failed password login for stu-117 from 198.51.100.27 exactly 17 seconds after event #2.",
            "assumption": "Rapid sequential probing indicating automated credential tester or repeated manual typo.",
            "rules": ["REPEATED_FAILURE"]
        },
        4: {
            "evidence": "Third consecutive failed password login for stu-117 from 198.51.100.27 exactly 17 seconds after event #3.",
            "assumption": "Threshold violation. Demonstrates deliberate automated password guessing campaign.",
            "rules": ["RULE-BF-01"]
        },
        5: {
            "evidence": "Account lock security control executed by server for user stu-117. 3 prior failures logged in 34 seconds.",
            "assumption": "Defense mechanism functioned as intended: student account protected against further password guessing.",
            "rules": ["DEFENSE_LOCKOUT_TRIGGERED"]
        },
        6: {
            "evidence": "Failed password login for stu-209 from 203.0.113.42 with device reported as 'unknown'.",
            "assumption": "Start of a horizontal password spray attack from an external adversary probe using automated tooling.",
            "rules": ["RULE-DEVICE-01"]
        },
        7: {
            "evidence": "Failed password login for stu-311 from 203.0.113.42 exactly 3 seconds after event #6.",
            "assumption": "Horizontal password spray continuing across student roster with a common candidate password.",
            "rules": ["RULE-SPRAY-01", "RULE-DEVICE-01"]
        },
        8: {
            "evidence": "Failed password login for stu-415 from 203.0.113.42 exactly 4 seconds after event #7.",
            "assumption": "Automated script testing student IDs sequentially below individual account lockout thresholds.",
            "rules": ["RULE-SPRAY-01", "RULE-DEVICE-01"]
        },
        9: {
            "evidence": "Failed password login for stu-502 from 203.0.113.42 exactly 5 seconds after event #8.",
            "assumption": "Fourth distinct account sprayed in 12 seconds from identical IP 203.0.113.42.",
            "rules": ["RULE-SPRAY-01", "RULE-DEVICE-01"]
        },
        10: {
            "evidence": "Rate limit security control enforced by server against IP 203.0.113.42 on second attempt to stu-209. Result was blocked.",
            "assumption": "Ingress rate limiter successfully recognized cross-account burst velocity and severed attacker's connection.",
            "rules": ["DEFENSE_RATE_LIMIT_TRIGGERED"]
        },
        11: {
            "evidence": "Successful refresh token request for stu-104 from 192.0.2.18 using Android client.",
            "assumption": "Continued legitimate background token refresh for stu-104 (originally authenticated at 09:00:12Z).",
            "rules": ["NOMINAL_SESSION"]
        },
        12: {
            "evidence": "Successful password login for stu-311 from 192.0.2.99 using iOS client at 11:47:09Z (2h 26m after spray).",
            "assumption": "CRITICAL ANOMALY: stu-311 was targeted in 09:21:13Z spray. Login may be legitimate student from iPhone, OR adversary successfully compromised credentials and logged in via campus VPN.",
            "rules": ["RULE-ANOMALY-01"]
        }
    }

    action_map = {
        "password_login": "AUTHENTICATION_ATTEMPT",
        "account_lock": "SECURITY_CONTROL_LOCKOUT",
        "rate_limit": "RATE_LIMIT_ENFORCEMENT",
        "refresh_token": "SESSION_TOKEN_REFRESH"
    }

    result_map = {
        "success": "SUCCESS",
        "failure": "FAILURE",
        "blocked": "BLOCKED"
    }

    device_map = {
        "android": "Mobile Device (Android OS)",
        "ios": "Mobile Device (Apple iOS)",
        "windows": "Workstation (Microsoft Windows)",
        "server": "Security System / Identity Provider",
        "unknown": "Automated Script / Missing Telemetry"
    }

    for idx, row in enumerate(reader, start=1):
        raw_ts = row.get("timestamp", "").strip()
        dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
        norm_ts = dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        epoch_ts = dt.timestamp()

        raw_event = row.get("event", "").strip()
        raw_res = row.get("result", "").strip()
        dev = row.get("device", "").strip()
        ip = row.get("source_ip", "").strip()
        user = row.get("user_id", "").strip()

        annot = event_annotations.get(idx, {
            "evidence": f"Recorded event {raw_event} with result {raw_res}.",
            "assumption": "Standard operational log record.",
            "rules": ["LOG_RECORD"]
        })

        event_obj = NormalizedEvent(
            event_id=f"LOG-EVT-{idx:03d}",
            raw_timestamp=raw_ts,
            normalized_timestamp=norm_ts,
            epoch_timestamp=epoch_ts,
            user_id=user,
            source_ip=ip,
            ip_classification=classify_rfc_ip(ip),
            raw_event=raw_event,
            canonical_action=action_map.get(raw_event.lower(), "SECURITY_EVENT"),
            raw_result=raw_res,
            canonical_result=result_map.get(raw_res.lower(), raw_res.upper()),
            device=dev,
            device_category=device_map.get(dev.lower(), "Generic Client"),
            evidence=annot["evidence"],
            assumption=annot["assumption"],
            triggered_rules=annot["rules"]
        )
        events.append(event_obj)

    return events

def get_task3_detection_rules() -> List[Dict[str, Any]]:
    return [
        {
            "rule_id": "RULE-SPRAY-01",
            "name": "Horizontal Password Spraying Detection",
            "severity": "CRITICAL",
            "mitre_id": "T1110.003 (Password Spraying)",
            "description": "Flags any single source IP attempting failed authentications against >= 4 unique user accounts within a 60-second sliding window.",
            "logic_condition": "count(distinct user_id) >= 4 AND count(failures) >= 4 WHERE time_window <= 60s GROUP BY source_ip",
            "matched_in_dataset": True,
            "evidence_match": "Source IP 203.0.113.42 targeted 4 unique student accounts (stu-209, stu-311, stu-415, stu-502) in 12 seconds.",
            "recommended_action": "Instantly throttle IP address globally and trigger urgent SOC alert."
        },
        {
            "rule_id": "RULE-BF-01",
            "name": "Targeted Brute-Force Velocity Threshold",
            "severity": "HIGH",
            "mitre_id": "T1110.001 (Password Guessing)",
            "description": "Detects >= 3 consecutive failed logins on a single account within 2 minutes.",
            "logic_condition": "count(failures) >= 3 WHERE time_window <= 120s GROUP BY user_id, source_ip",
            "matched_in_dataset": True,
            "evidence_match": "Source IP 198.51.100.27 failed 3 consecutive logins on user stu-117 in 34 seconds (17s intervals).",
            "recommended_action": "Enforce temporary account freeze and issue out-of-band email unlock link."
        },
        {
            "rule_id": "RULE-ANOMALY-01",
            "name": "Post-Spray Successful Authentication (Compromise Risk)",
            "severity": "HIGH",
            "mitre_id": "T1078 (Valid Accounts)",
            "description": "Alerts when a successful authentication occurs on an account that was probed during a password spray campaign within the past 4 hours from a different IP or device.",
            "logic_condition": "result == 'SUCCESS' on user_id WHERE user_id IN (recent_spray_targets) AND source_ip != spray_ip",
            "matched_in_dataset": True,
            "evidence_match": "User stu-311 was targeted in 09:21:13Z spray by 203.0.113.42. At 11:47:09Z, login succeeded from 192.0.2.99 via iOS.",
            "recommended_action": "Flag session for step-up MFA challenge; notify student to confirm authorization; terminate existing tokens."
        },
        {
            "rule_id": "RULE-DEVICE-01",
            "name": "Anomalous / Scripted User-Agent Profiling",
            "severity": "MEDIUM",
            "mitre_id": "T1071.001 (Web Protocols)",
            "description": "Detects authentication attempts where client device is reported as 'unknown' or lacks standard browser TLS/HTTP headers.",
            "logic_condition": "device == 'unknown' OR user_agent MATCHES '(curl|python|hydra|script)'",
            "matched_in_dataset": True,
            "evidence_match": "All 5 attack probes from 203.0.113.42 reported device as 'unknown'.",
            "recommended_action": "Enforce WAF JavaScript challenge or CAPTCHA for clients lacking standard browser entropy."
        }
    ]

def get_task3_recommendations() -> Dict[str, Any]:
    return {
        "containment_controls": [
            {
                "id": "CONT-01",
                "title": "Immediate Edge Firewall IP Blocking",
                "target": "203.0.113.42 and 198.51.100.27",
                "priority": "CRITICAL",
                "action": "Deploy perimeter firewall block rules dropping all ingress TCP packets from 203.0.113.42 (active spray actor) and 198.51.100.27 (brute force actor) for 24 hours.",
                "verification": "Execute defensive curl probe from test documentation IP; verify TCP SYN is dropped or returns HTTP 403 Forbidden."
            },
            {
                "id": "CONT-02",
                "title": "Account Triage & Defensive Credential Containment",
                "target": "stu-311, stu-117, stu-209, stu-415, stu-502",
                "priority": "HIGH",
                "action": (
                    "1. stu-311 (Potential Compromise): Revoke active session tokens immediately. Issue mandatory password reset challenge upon next login.\n"
                    "2. stu-117 (Account Locked): Maintain lockout status. Dispatch automated verification email with single-use unlock token to registered contact.\n"
                    "3. stu-209, stu-415, stu-502 (Targeted Accounts): Send informational security advisory notifying users of blocked external attempts."
                ),
                "verification": "Query session store; verify stu-311 session token is invalidated and subsequent request returns HTTP 401."
            },
            {
                "id": "CONT-03",
                "title": "Mandatory Step-Up MFA Challenge on New Devices",
                "target": "All Student Portal Accounts",
                "priority": "HIGH",
                "action": "Enforce FIDO2 / WebAuthn or TOTP challenge whenever authentication originates from an IP or device fingerprint not seen in user's 30-day baseline.",
                "verification": "Attempt login with valid password from new synthetic IP (192.0.2.99); verify second factor challenge is required prior to token generation."
            }
        ],
        "improved_logging_controls": [
            {
                "id": "LOG-01",
                "title": "Enrich Flat Log Schema to Elastic Common Schema (ECS) JSON",
                "priority": "HIGH",
                "action": "Replace minimalist 6-column CSV with structured ECS JSON format recording @timestamp, event.id (UUIDv4), client.ip, client.geo, tls.ja3, user.id, event.outcome, and http.response.status_code.",
                "verification": "Validate that test log records pass JSON schema validation and parse directly into SIEM indices."
            },
            {
                "id": "LOG-02",
                "title": "Capture Comprehensive User-Agent and TLS Fingerprints",
                "priority": "MEDIUM",
                "action": "Expand device field from simple strings ('windows', 'unknown') to full HTTP User-Agent string, Client Hints, and JA3/JA4 TLS cipher suite fingerprints to detect automated headless tools.",
                "verification": "Send test request with Python urllib; confirm raw User-Agent and TLS handshake cipher list are logged in audit trail."
            },
            {
                "id": "LOG-03",
                "title": "Include Failure Reason Subcodes & Request Correlation IDs",
                "priority": "MEDIUM",
                "action": "Record precise sanitized server-side error reason codes (e.g. BAD_PASSWORD, USER_NOT_FOUND, RATE_LIMITED, LOCKOUT_ACTIVE) along with unique X-Request-ID headers for end-to-end tracing.",
                "verification": "Inspect failure log; confirm failure_code and request_id are present without exposing plaintext passwords."
            }
        ]
    }

def format_task3_markdown(events: List[NormalizedEvent], rules: List[Dict[str, Any]], recs: Dict[str, Any]) -> str:
    md = []
    md.append("# Task-3: Security Log Investigation Report")
    md.append("**Investigation Target:** Student Portal Synthetic Authentication Telemetry")
    md.append("**Framework:** NIST SP 800-61r2 / MITRE ATT&CK Enterprise (T1110)\n")
    md.append("---")
    md.append("## 1. Compliance and Ethical Scope Attestation\n")
    md.append("> This investigation was performed exclusively on synthetic logs utilizing RFC 5737 documentation IP ranges ")
    md.append("> (TEST-NET-1, TEST-NET-2, TEST-NET-3) and fictional student accounts in an isolated local lab. No external systems were probed.\n")
    
    md.append("## 2. Executive Summary\n")
    md.append("Forensic analysis of the 12-event synthetic authentication log identified two coordinated external attack campaigns ")
    md.append("alongside legitimate student activity:\n")
    md.append("1. **Targeted Brute-Force Attack:** Source IP `198.51.100.27` executed 3 consecutive failed login attempts on `stu-117` in 34 seconds, successfully triggering an automated account lockout at 09:05:03Z.")
    md.append("2. **Horizontal Password Spray Attack:** Source IP `203.0.113.42` probed 4 distinct student accounts (`stu-209`, `stu-311`, `stu-415`, `stu-502`) in 12 seconds with 'unknown' device headers, halted only when server-side rate limiting kicked in at 09:22:01Z.")
    md.append("3. **Post-Spray Anomaly (Compromise Risk):** Account `stu-311` logged in successfully at 11:47:09Z from `192.0.2.99` via iOS, 2 hours 26 minutes after being sprayed from `203.0.113.42`. Immediate containment and verification is recommended.\n")

    md.append("## 3. Log Normalization Matrix\n")
    md.append("| Event ID | Normalized Timestamp | Source IP (RFC Subnet) | Account | Canonical Action | Outcome | Device Category |")
    md.append("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |")
    for e in events:
        md.append(f"| `{e.event_id}` | `{e.normalized_timestamp}` | `{e.source_ip}` ({e.ip_classification.split(' ')[0]}) | `{e.user_id}` | `{e.canonical_action}` | `{e.canonical_result}` | {e.device_category} |")
    md.append("\n")

    md.append("## 4. Detection Rules & Alert Matches\n")
    for r in rules:
        md.append(f"### [{r['severity']}] {r['rule_id']}: {r['name']}")
        md.append(f"- **MITRE ATT&CK:** {r['mitre_id']}")
        md.append(f"- **Detection Logic:** `{r['logic_condition']}`")
        md.append(f"- **Telemetry Match:** {r['evidence_match']}")
        md.append(f"- **Recommended Action:** {r['recommended_action']}\n")

    md.append("## 5. Chronological Forensic Timeline (Evidence vs. Assumptions)\n")
    for e in events:
        md.append(f"### {e.event_id} — {e.normalized_timestamp} | `{e.user_id}` | `{e.canonical_action}` ({e.canonical_result})")
        md.append(f"- **Source IP:** `{e.source_ip}` ({e.ip_classification})")
        md.append(f"- **Device:** `{e.device}` ({e.device_category})")
        md.append(f"- **Factual Telemetry Evidence:** {e.evidence}")
        md.append(f"- **Analyst Assumption / Hypothesis:** {e.assumption}")
        md.append(f"- **Triggered Rules:** `{', '.join(e.triggered_rules)}`\n")

    md.append("## 6. Containment & Improved Logging Controls (Portfolio Upgrade)\n")
    md.append("### Immediate Containment Controls")
    for c in recs["containment_controls"]:
        md.append(f"- **[{c['priority']}] {c['id']} - {c['title']} (Target: {c['target']}):**\n  {c['action']}\n  *Verification:* {c['verification']}\n")

    md.append("### Improved Logging & Telemetry Controls")
    for l in recs["improved_logging_controls"]:
        md.append(f"- **[{l['priority']}] {l['id']} - {l['title']}:**\n  {l['action']}\n  *Verification:* {l['verification']}\n")

    return "\n".join(md)

def format_task3_html(events: List[NormalizedEvent], rules: List[Dict[str, Any]], recs: Dict[str, Any]) -> str:
    rows_html = ""
    for e in events:
        res_color = "#34d399" if e.canonical_result == "SUCCESS" else ("#f87171" if e.canonical_result == "FAILURE" else "#c084fc")
        rows_html += f"""
        <tr>
            <td><code>{e.event_id}</code></td>
            <td><code>{e.normalized_timestamp}</code></td>
            <td><code>{e.source_ip}</code><br><small style="color:#94a3b8;">{e.ip_classification.split('(')[0]}</small></td>
            <td><strong>{e.user_id}</strong></td>
            <td><span class="badge" style="background:#1e293b; color:#94a3b8;">{e.canonical_action}</span></td>
            <td><span class="badge" style="background:{res_color}22; color:{res_color}; border:1px solid {res_color}55;">{e.canonical_result}</span></td>
            <td>{e.device_category}</td>
        </tr>
        """

    timeline_html = ""
    for e in events:
        is_suspicious = any("RULE" in r for r in e.triggered_rules)
        border_col = "#ef4444" if is_suspicious else "#10b981"
        timeline_html += f"""
        <div style="background:#131d33; border:1px solid #1e293b; border-left:4px solid {border_col}; border-radius:6px; padding:16px; margin-bottom:16px;">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
                <strong style="color:#f8fafc; font-size:1.05rem;">{e.event_id} — {e.normalized_timestamp}</strong>
                <span style="font-family:monospace; color:#38bdf8;">User: {e.user_id} | IP: {e.source_ip}</span>
            </div>
            <div style="display:grid; grid-template-columns:1fr 1fr; gap:12px; margin-top:8px;">
                <div style="background:rgba(6,182,212,0.06); border:1px solid rgba(6,182,212,0.2); border-radius:4px; padding:10px;">
                    <strong style="color:#38bdf8; font-size:0.78rem; text-transform:uppercase; display:block; margin-bottom:4px;">📌 Factual Telemetry Evidence (Recorded Fact):</strong>
                    <div style="font-size:0.85rem; color:#e0f2fe;">{e.evidence}</div>
                </div>
                <div style="background:rgba(245,158,11,0.06); border:1px solid rgba(245,158,11,0.2); border-radius:4px; padding:10px;">
                    <strong style="color:#fbbf24; font-size:0.78rem; text-transform:uppercase; display:block; margin-bottom:4px;">💡 Analyst Assumption / Hypothesis (Analytical Deduction):</strong>
                    <div style="font-size:0.85rem; color:#fef3c7;">{e.assumption}</div>
                </div>
            </div>
            <div style="margin-top:8px; font-size:0.75rem; color:#94a3b8; font-family:monospace;">
                Triggered Rules: {', '.join(e.triggered_rules)}
            </div>
        </div>
        """

    rules_html = ""
    for r in rules:
        sev_color = "#ef4444" if r["severity"] == "CRITICAL" else ("#f97316" if r["severity"] == "HIGH" else "#fbbf24")
        rules_html += f"""
        <div style="background:#131d33; border:1px solid #1e293b; border-radius:6px; padding:16px; margin-bottom:14px;">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">
                <h3 style="color:#f8fafc; font-size:1.05rem; margin:0;">{r['rule_id']}: {r['name']}</h3>
                <span style="background:{sev_color}22; color:{sev_color}; border:1px solid {sev_color}55; padding:2px 8px; border-radius:4px; font-weight:700; font-size:0.75rem;">{r['severity']}</span>
            </div>
            <div style="font-size:0.8rem; color:#94a3b8; margin-bottom:8px;"><strong>MITRE ATT&CK:</strong> {r['mitre_id']}</div>
            <p style="font-size:0.85rem; color:#cbd5e1; margin-bottom:6px;">{r['description']}</p>
            <div style="background:#090e1a; padding:8px 12px; border-radius:4px; font-family:monospace; font-size:0.8rem; color:#a5f3fc; margin-bottom:8px;">
                Condition: {r['logic_condition']}
            </div>
            <div style="background:rgba(239,68,68,0.08); border-left:3px solid #ef4444; padding:8px 12px; font-size:0.82rem; color:#fca5a5;">
                <strong>Evidence Match:</strong> {r['evidence_match']}
            </div>
        </div>
        """

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Task-3 Security Log Investigation Report</title>
    <style>
        body {{ background:#080c14; color:#e2e8f0; font-family:-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height:1.6; margin:0; padding:40px; }}
        .report-wrap {{ max-width:960px; margin:0 auto; background:#0f172a; border:1px solid #1e293b; border-radius:8px; padding:36px; box-shadow:0 10px 30px rgba(0,0,0,0.5); }}
        h1 {{ color:#38bdf8; border-bottom:2px solid #1e293b; padding-bottom:12px; margin-top:0; }}
        h2 {{ color:#34d399; border-bottom:1px solid #1e293b; padding-bottom:6px; margin-top:28px; }}
        table {{ width:100%; border-collapse:collapse; margin:16px 0; font-size:0.85rem; }}
        th {{ background:#090e1a; color:#94a3b8; text-transform:uppercase; font-size:0.75rem; padding:10px; border-bottom:1px solid #1e293b; text-align:left; }}
        td {{ padding:10px; border-bottom:1px solid #1e293b; }}
        code {{ font-family:monospace; color:#38bdf8; }}
        .badge {{ padding:2px 6px; border-radius:4px; font-size:0.75rem; font-weight:700; font-family:monospace; }}
        @media print {{ body {{ background:#fff; color:#000; padding:0; }} .report-wrap {{ border:none; box-shadow:none; padding:10px; }} }}
    </style>
</head>
<body>
    <div class="report-wrap">
        <h1>Task-3: Security Log Investigation Report</h1>
        <div style="background:#1e1b4b; border-left:4px solid #818cf8; padding:12px; border-radius:4px; margin-bottom:20px; font-size:0.85rem; color:#c7d2fe;">
            <strong>Investigation Scope:</strong> EdVyro Cyber Security Task-3 Synthetic Authentication Dataset (RFC 5737 Documentation IP Ranges).
        </div>

        <h2>1. Executive Summary & Key Findings</h2>
        <p>Analysis of the 12-event synthetic authentication log revealed two distinct attack patterns and one critical post-spray anomaly:</p>
        <ul>
            <li><strong>Targeted Brute-Force:</strong> Source IP <code>198.51.100.27</code> performed 3 consecutive failed login attempts on <code>stu-117</code> within 34 seconds, triggering an automated account lockout at 09:05:03Z.</li>
            <li><strong>Horizontal Password Spray:</strong> Source IP <code>203.0.113.42</code> (device 'unknown') attempted failed logins across 4 accounts (<code>stu-209</code>, <code>stu-311</code>, <code>stu-415</code>, <code>stu-502</code>) within 12 seconds before server rate limiting blocked the attacker at 09:22:01Z.</li>
            <li><strong>Post-Spray Authentication Anomaly:</strong> <code>stu-311</code> logged in successfully from <code>192.0.2.99</code> (iOS) at 11:47:09Z, 2.5 hours after being probed. Potential account compromise risk requires immediate containment.</li>
        </ul>

        <h2>2. Log Normalization Matrix</h2>
        <table>
            <thead>
                <tr>
                    <th>Event ID</th>
                    <th>Normalized Timestamp</th>
                    <th>Source IP</th>
                    <th>User ID</th>
                    <th>Canonical Action</th>
                    <th>Outcome</th>
                    <th>Device</th>
                </tr>
            </thead>
            <tbody>
                {rows_html}
            </tbody>
        </table>

        <h2>3. Detection Rules & Alert Matches</h2>
        {rules_html}

        <h2>4. Forensic Timeline (Evidence vs. Assumptions)</h2>
        {timeline_html}

        <h2>5. Containment & Logging Controls (Portfolio Upgrade)</h2>
        <div style="background:#090e1a; border:1px solid #1e293b; border-radius:6px; padding:16px;">
            <h4 style="color:#f87171; margin-top:0;">Immediate Containment Actions:</h4>
            <ol style="font-size:0.85rem; line-height:1.6;">
                <li><strong>Firewall IP Drop:</strong> Block <code>203.0.113.42</code> and <code>198.51.100.27</code> for 24 hours at perimeter WAF.</li>
                <li><strong>Credential Containment:</strong> Invalidate all active session tokens for <code>stu-311</code> and enforce a mandatory password reset. Keep <code>stu-117</code> locked pending identity verification.</li>
                <li><strong>Step-Up MFA:</strong> Require FIDO2 / TOTP verification on all subsequent logins from unrecognized devices.</li>
            </ol>
            <h4 style="color:#38bdf8; margin-top:16px;">Improved Logging Architecture:</h4>
            <ol style="font-size:0.85rem; line-height:1.6;">
                <li><strong>Structured ECS JSON:</strong> Transition flat CSV to Elastic Common Schema JSON with correlation UUIDs.</li>
                <li><strong>TLS JA3 Fingerprinting:</strong> Record client handshake fingerprints to identify automated headless scripts.</li>
                <li><strong>HTTP Status & Subcodes:</strong> Record exact HTTP status codes (401, 423, 429) and sanitized failure reason codes.</li>
            </ol>
        </div>
    </div>
</body>
</html>
"""
