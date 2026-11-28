# Cybersecurity Defensive Analysis Lab (Student Portal SOC)

[![Defensive Security](https://img.shields.io/badge/Security-Defensive%20Only-emerald.svg)](#)
[![Python Version](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12-cyan.svg)](#)
[![NIST SP 800-61r2](https://img.shields.io/badge/Compliance-NIST%20SP%20800--61r2-blue.svg)](#)
[![WCAG 2.1 AA](https://img.shields.io/badge/Accessibility-WCAG%202.1%20AA-purple.svg)](#)

A professional, full-stack cybersecurity defensive analysis platform and Security Operations Center (SOC) dashboard built for the **EdVyro Cyber Security Internship Task Brief**.

The application analyzes authentication telemetry for a student portal operating exclusively on `localhost` or an isolated virtual machine, establishes baseline normal activity, identifies brute-force and password-spray attack clusters, differentiates benign user typos from attacks, reconstructs forensic timelines, maps threats using a 6-step framework, and exports structured incident reports.

---

## 1. Core Modules & Features

### 📊 A. Security Dashboard
- **Real-Time KPIs**: Total authentication attempts, successful logins, failed attempts with failure percentage, unique source IPs, suspicious indicators, and active attack clusters.
- **Interactive Time-Series Visualization**: Pure SVG responsive hourly activity chart comparing total, successful, failed, and anomalous attack burst events with hover tooltips.
- **Incident Severity Distribution**: High-contrast SVG donut chart displaying Critical, High, Medium, Low, and Informational event proportions.
- **Origin & Target Profiling**: Interactive tables highlighting top source IPs (with RFC documentation classification) and top targeted student accounts.
- **Recent Security Incidents**: Real-time SOC alert feed showing correlated attack clusters with duration, attempt velocity, and indicators.

### 📥 B. Authentication Log Analyzer & Baseline Engine
- **Robust CSV Ingestion**: Drag-and-drop file upload supporting flexible header aliases (`timestamp`, `source_ip`, `username`, `status`, `user_agent`, `failure_reason`).
- **Data Quality & Sanitization**: Detects missing fields, corrupt dates, malformed line lengths, and duplicate rows without crashing.
- **Baseline Formulation**: Automatically computes diurnal usage profiles (normal operating hours 07:00–22:59 vs. off-hours nocturnal activity 23:00–06:59) and normal human failure baseline (4–8%).
- **Heuristic Classifier**: Differentiates benign student typing mistakes (1–3 failures followed by success with human intervals) from malicious attacks (sustained failures, sub-second intervals, password spraying).

### ⏱️ C. Chronological Incident Timeline
- Forensic chronological sequence of all authentication events.
- Dynamic filtering by **Severity** (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`), **Outcome** (`SUCCESS`, `FAILURE`, `LOCKED`), **Event Type**, and **Full-Text Search** across IP, username, and investigation notes.
- Correlated incident reference IDs (`INC-BRUTE-001`, `INC-SPRAY-001`, `MISTAKE-user`).

### 🎯 D. Structured 6-Step Threat Modelling
Implements the required structured framework:
1. **Asset and Owner**
2. **Trust Boundary and Entry Point**
3. **Threat Scenario and Precondition**
4. **Existing Control and Evidence** (directly tied to ingested telemetry)
5. **Risk Rating with Rationale** (CVSS v3.1 vector & qualitative rating)
6. **Recommended Mitigation and Verification Step**

### 🛡️ E. Practical Defensive Recommendations
Defensive engineering controls with clear visual separation between:
- **[OBSERVED EVIDENCE]**: Factual metrics and indicators from the log file.
- **[INFERRED RISK]**: Potential impact, account takeover probability, and resource exhaustion.
- **[RECOMMENDED ACTION]**: Step-by-step remediation guide.
- **[TECHNICAL SPECIFICATION]**: Leaky bucket rate limiting (Nginx/Redis), progressive lockout backoff, WebAuthn/FIDO2 MFA, and ECS JSON logging.
- **[VERIFICATION METHOD]**: Concrete, safe commands to verify the defense locally.

### 📄 F. Structured Incident Report Generator
- **Compliance Attestation**: Formal statement confirming the testing environment was owned or explicitly authorized.
- Structured following **NIST SP 800-61 Rev. 2** guidelines: Scope, Methodology, Finding Title, Affected Component, Technical Evidence, Impact Assessment, Reproducible Defensive Verification, Remediation, and Retest Result.
- **Multi-Format Export**: One-click download as **Markdown (`.md`)**, **JSON (`.json`)**, or open as a **Print-Ready HTML Executive Report**.

### 🎓 G. Secure Authentication Lab (Task-2 Implementation)
- **Safe Password Storage**: Server-side PBKDF2-HMAC-SHA256 hashing with 600,000 iterations and 32-byte cryptographically secure salts.
- **Server-Side Input Validation**: Regex-enforced username, RFC 5322 email validation, and strict password complexity policy.
- **Secure Session Management**: Cryptographically random 256-bit session tokens (`secrets.token_urlsafe(32)`), `HttpOnly; SameSite=Strict; Path=/; Max-Age=3600` cookie protection, 60-minute sliding expiration, and server-side invalidation upon logout.
- **Rate Limiting & Generic Errors**: Leaky-bucket rate limiter enforcing maximum 5 attempts per 15 minutes (6th attempt returns HTTP 429 with `Retry-After: 900`). Identical `"Invalid username or password."` error messages for both non-existent users and incorrect passwords (zero username enumeration).
- **Live Student Portal UI**: Full interactive web interface at `/portal` with built-in attack simulation and defensive verification tools.

### 🔍 H. Task-3: Security Log Investigation & Threat Analysis
- **Log Normalization Engine**: Ingests the official 12-event synthetic dataset, transforms heterogeneous timestamps to RFC 3339 UTC, classifies RFC 5737 documentation subnets (`TEST-NET-1`, `TEST-NET-2`, `TEST-NET-3`), and standardizes canonical action taxonomies.
- **SIEM Detection Rules**: Formulates and correlates detection rules mapped to MITRE ATT&CK:
  - `RULE-SPRAY-01`: Horizontal Password Spraying Detection (`T1110.003`)
  - `RULE-BF-01`: Targeted Brute-Force Velocity Threshold (`T1110.001`)
  - `RULE-ANOMALY-01`: Post-Spray Successful Authentication / Compromise Risk (`T1078`)
  - `RULE-DEVICE-01`: Anomalous / Scripted User-Agent Profiling (`T1071.001`)
- **Strict Evidence vs. Assumption Separation**: Chronological forensic reconstruction clearly isolating unalterable logged telemetry facts from analytical hypotheses and threat attribution.
- **Actionable Containment & Logging Playbook**: Operational response protocols (`CONT-01`, `CONT-02`, `CONT-03`) and Elastic Common Schema (ECS) logging enhancements (`LOG-01`, `LOG-02`, `LOG-03`).
- **One-Click Multi-Format Export**: Download complete Task-3 incident report as Markdown (`.md`) or printable executive HTML.

---

## 2. Security Boundaries & Strict Rules

> [!IMPORTANT]
> **Strict Rules of Engagement:**
> - The application operates exclusively against `localhost`, a private host-only virtual machine network, or a local OWASP Juice Shop / DVWA instance.
> - **Never** scan public IP addresses or target external student/university systems.
> - **Never** execute credential stuffing or offensive brute-force attacks against third-party systems.
> - All synthetic datasets strictly use **RFC 5737 documentation IP ranges** (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 1918 private ranges, and `127.0.0.1`.
> - All synthetic logs and reports redact passwords and sensitive personal information.

---

## 3. Project Directory Structure

```
intern/
├── app/
│   ├── __init__.py
│   ├── server.py                   # Multi-threaded HTTP server & REST dispatcher
│   ├── config.py                   # App configuration & analysis session cache
│   ├── api/
│   │   ├── __init__.py
│   │   ├── routes_auth_logs.py     # Upload, preset loader, current analysis API
│   │   ├── routes_threat_model.py  # Threat model endpoints
│   │   ├── routes_recommendations.py# Defensive recommendation endpoints
│   │   └── routes_reports.py       # Incident report generator & export API
│   ├── core/
│   │   ├── __init__.py
│   │   ├── analyzer.py             # Analysis coordinator & baseline engine
│   │   ├── parser.py               # CSV parser, validator, sanitation & IP checker
│   │   ├── clustering.py           # Sliding-window attack clustering (Spray, Brute-force)
│   │   ├── mistake_classifier.py   # Heuristic classifier (User typos vs attacks)
│   │   ├── timeline_builder.py     # Chronological forensic timeline builder
│   │   ├── threat_model.py         # 6-step threat modelling generator
│   │   ├── report_generator.py     # NIST SP 800-61r2 report & export formatter
│   │   ├── auth_service.py         # Task-2 PBKDF2 hashing, rate limiter & session store
│   │   └── task3_investigation.py  # Task-3 Normalization, detection rules & evidence mapping
│   └── models/
│       ├── __init__.py
│       └── schemas.py              # Strongly-typed dataclass schemas
├── static/
│   ├── index.html                  # Accessible SOC Dark Theme interface (Tabs 1-7)
│   ├── portal.html                 # Student Portal web application (/portal)
│   ├── css/
│   │   └── dashboard.css           # High-contrast cybersecurity SOC stylesheet
│   └── js/
│       ├── app.js                  # Main UI state controller & event bindings
│       ├── charts.js               # Offline pure-SVG responsive charts
│       └── components.js           # Reusable UI cards, tables, and toast alerts
├── data/
│   ├── synthetic_auth_logs.csv     # Comprehensive SOC dataset (400+ events)
│   ├── sample_brute_force.csv      # Targeted brute-force attack dataset
│   ├── sample_password_spray.csv   # Horizontal password-spray dataset
│   ├── sample_user_mistakes.csv    # Benign user typos & recovery dataset
│   ├── sample_malformed_edge.csv   # Edge cases: malformed rows, missing fields, dupes
│   └── task3_synthetic_auth_log.csv# Official Task-3 12-event synthetic authentication log
├── tests/
│   ├── __init__.py
│   ├── test_all.py                 # Core unit test suite
│   ├── test_api_server.py          # API server integration test suite
│   ├── test_secure_auth.py         # Task-2 secure authentication unit tests
│   └── test_task3_investigation.py # Task-3 normalization, rules & timeline tests
├── scripts/
│   ├── generate_synthetic_data.py  # Script to generate realistic test datasets
│   └── run_defensive_test.py       # Defensive verification test runner
├── docs/
│   ├── ARCHITECTURE.md             # Complete system architecture documentation
│   ├── SOC_ANALYST_GUIDE.md        # Feature walkthrough & investigation guide
│   ├── THREAT_MODEL_STUDENT_PORTAL.md # Formal 6-section threat model document
│   ├── ACCESSIBILITY_EVALUATION.md # WCAG 2.1 AA accessibility audit evidence
│   ├── SECURE_AUTHENTICATION_LAB.md# Task-2 secure authentication implementation guide
│   └── TASK3_SECURITY_LOG_INVESTIGATION.md # Task-3 security log investigation report
├── .env.example                    # Environment variable template without secrets
├── requirements.txt                # Optional Python dependencies
├── run.py                          # Single-command launcher
└── README.md                       # Main project documentation
```

---

## 4. Installation & Quick Start

### Prerequisites
- Python 3.10, 3.11, or 3.12 installed on Windows, Linux, or macOS.
- No external packages or compiled C/Rust DLLs required — engineered with standard library resilience.

### Step 1: Clone or Navigate to the Project
```bash
cd intern
```

### Step 2: (Optional) Set Environment Variables
```bash
cp .env.example .env
```

### Step 3: Launch the SOC Dashboard
Run the single-command launcher:
```bash
python run.py
```
To automatically open your default web browser on launch:
```bash
python run.py --open
```

The SOC dashboard will be accessible immediately at:
👉 **`http://127.0.0.1:8000/`**

---

## 5. Automated Verification & Testing

### Running the Core Unit Tests
```bash
python -m unittest tests/test_all.py
```
*Output:*
```text
Ran 12 tests in 0.006s - OK
```

### Running the HTTP API Integration Tests
```bash
python -m unittest tests/test_api_server.py
```
*Output:*
```text
Ran 6 tests in 1.101s - OK
```

### Running the Task-3 Security Log Investigation Tests
```bash
python -m unittest tests/test_task3_investigation.py
```
*Output:*
```text
Ran 11 tests in 0.008s - OK
```

### Running the Entire Test Suite
```bash
python -m unittest discover tests -p "test_*.py"
```
*Output:*
```text
Ran 36 tests in 7.961s - OK
```

### Running the Defensive Lab Verification Script
```bash
python scripts/run_defensive_test.py
```
*Output:*
```text
======================================================================
      RUNNING DEFENSIVE VERIFICATION CHECKS (LOCALHOST ONLY)
======================================================================
[1] Testing Valid Comprehensive Dataset Parsing...
    ✓ Valid dataset parsed: 400 attempts, 75 failures (18.75%)
[2] Testing Malformed CSV, Corrupt Dates & Duplicate Row Sanitization...
    ✓ Malformed rows caught: 5, Duplicates filtered: 1
[3] Testing Empty Dataset Handling...
    ✓ Empty dataset handled safely without crash.
[4] Testing Authentication Failure Clustering & Threat Detection...
    ✓ Targeted Brute-Force Detected: 3 cluster(s) from IP 198.51.100.45
    ✓ Password Spray Detected: 1 cluster(s) spraying 14 student accounts
    ✓ Credential Stuffing Probes: 1 cluster(s)
    ✓ Off-Hours Nocturnal Anomalies: 1 cluster(s)
[5] Testing User Typo vs Malicious Attack Differentiation...
    ✓ Benign User Mistakes Identified: 19 user(s) (1-3 typos resolved by success)
    ✓ Suspicious Attacks Identified: 1 account(s) (sustained uncorrected failures)
[6] Testing Incident Timeline Generation...
    ✓ Timeline synthesized with 400 correlated investigation events.
[7] Testing 6-Section Threat Model and Defensive Recommendations...
    ✓ 6-Section Threat Models: 4 scenarios verified.
    ✓ Defensive Engineering Controls: 5 actionable recommendations verified.
======================================================================
      ALL DEFENSIVE LAB VERIFICATIONS PASSED SUCCESSFULLY!
======================================================================
```

---

## 6. How the Heuristic Differentiator Works

A core requirement is distinguishing normal student mistakes from malicious probing:

```
                          Authentication Event
                                   │
                                   ▼
                       Failed Login Detected
                                   │
                ┌──────────────────┴──────────────────┐
                ▼                                     ▼
        Inter-arrival > 2.0s                 Inter-arrival < 1.5s
       & Total Fails: 1 to 3                 OR Sustained Fails >= 4
                │                                     │
                ▼                                     ▼
   Resolved by SUCCESS outcome?              Exhaustion / Wordlist Probing
        ┌───────┴───────┐                             │
       YES              NO                            │
        │               │                             │
        ▼               ▼                             ▼
   LIKELY USER     ABANDONED /               SUSPICIOUS ATTACK
     MISTAKE       SINGLE TYPO               (Brute Force / Spray)
```

1. **User Mistake**:
   - 1 to 3 failed attempts on a valid username followed directly by a `SUCCESS` login from the same IP and User-Agent.
   - Human inter-arrival latency ($> 2.0$ seconds between keystrokes).
   - Reason: User mistyped password or had Caps Lock enabled, then corrected it.
2. **Suspicious Attack**:
   - $\ge 4$ consecutive failures without resolution.
   - Sub-second or machine-speed request velocity ($< 1.5$ seconds interval).
   - Horizontal targeting of multiple distinct usernames from a single source IP.

---

## 7. Report Export Capabilities

From the **Incident Reports** tab:
1. **Export Markdown (`.md`)**: Generates an audit-ready Markdown document complete with findings, technical evidence, impact assessments, and remediation code.
2. **Export JSON (`.json`)**: Machine-readable JSON object matching the `IncidentReport` schema for SIEM/SOAR ingestion.
3. **Open / Print HTML**: Opens a formatted, printable SOC executive report styled for formal submission.

---

## 8. Compliance Attestation

This project was developed strictly in accordance with ethical cybersecurity practices, the EdVyro Cyber Security Internship Task Brief, and CFAA guidelines. All testing was confined to local host-only networks and documentation IP address ranges (RFC 5737). No public infrastructure or external services were probed or impacted.
