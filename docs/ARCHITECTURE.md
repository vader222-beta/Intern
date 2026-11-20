# System Architecture: Cybersecurity Defensive Analysis Lab

## 1. Architectural Overview

The **Cybersecurity Defensive Analysis Lab** is an enterprise-grade, defensive Security Operations Center (SOC) dashboard and forensic analysis engine engineered to analyze synthetic authentication telemetry for a student portal. The system is architected in accordance with **NIST SP 800-61 Rev. 2** (Computer Security Incident Handling Guide) and mapped to **MITRE ATT&CK Enterprise (T1110 - Brute Force)**.

The solution operates strictly in an isolated, local environment (localhost or host-only virtual machine) without external network dependencies, offensive payloads, or third-party scanning.

```
+-----------------------------------------------------------------------------------+
|                           PRESENTATION LAYER (SOC UI)                             |
|  - High-Contrast Dark SOC Theme (Charcoal, Cyan & Emerald accents)                |
|  - Interactive Real-Time SVG Time-Series Activity Chart & Severity Donut          |
|  - KPI Telemetry Cards, Multi-Criteria Timeline Filter, Forensic Incident Cards   |
+-----------------------------------------------------------------------------------+
                                         |
                                         | REST / JSON APIs (HTTP GET/POST)
                                         v
+-----------------------------------------------------------------------------------+
|                             API & DISPATCH LAYER                                  |
|  - Python Multi-Threaded HTTP Server (`app/server.py`)                            |
|  - Endpoints: Ingestion, Baseline, Clusters, Threats, Recommendations, Reports     |
|  - In-Memory State Cache (`app/config.py`)                                        |
+-----------------------------------------------------------------------------------+
                                         |
                                         v
+-----------------------------------------------------------------------------------+
|                          CORE SECURITY ANALYSIS ENGINE                            |
|                                                                                   |
|  +--------------------+  +--------------------+  +-----------------------------+  |
|  |   CSV PARSER &     |  | BASELINE TELEMETRY |  |   ATTACK CLUSTERING &       |  |
|  |     SANITIZER      |  |     CALCULATOR     |  |    HEURISTIC ENGINE         |  |
|  | (Flexible headers, |  | (Diurnal profile,  |  | (Sliding window, velocity,  |  |
|  |  malformed rows,   |  |  normal failure    |  |  spray, brute force,        |  |
|  |  duplicate dedupe) |  |  percentage)       |  |  stuffing, off-hours)       |  |
|  +--------------------+  +--------------------+  +-----------------------------+  |
|                                                                                   |
|  +--------------------+  +--------------------+  +-----------------------------+  |
|  | MISTAKE CLASSIFIER |  |   THREAT MODELLING |  |      INCIDENT REPORT        |  |
|  | (Typo vs Attack    |  |       FRAMEWORK    |  |         GENERATOR           |  |
|  |  differentiation)  |  | (6-section model,  |  | (NIST compliant, Markdown, |  |
|  |                    |  |  CVSS scoring)     |  |  JSON, printable HTML)      |  |
|  +--------------------+  +--------------------+  +-----------------------------+  |
+-----------------------------------------------------------------------------------+
                                         |
                                         v
+-----------------------------------------------------------------------------------+
|                             DATA & STORAGE LAYER                                  |
|  - Synthetic Authentication Datasets (`data/*.csv`)                               |
|  - Standard RFC 5737 Documentation Ranges (192.0.2.0/24, 198.51.100.0/24, etc.)   |
|  - Edge-case Datasets (Malformed rows, Duplicates, User Typos, Sprays, Bursts)    |
+-----------------------------------------------------------------------------------+
```

---

## 2. Component Separation & Responsibilities

### 2.1. Presentation Layer (`static/`)
- **`static/index.html`**: Clean semantic HTML5 layout with WCAG 2.1 AA accessibility compliance, ARIA attributes, and accessible keyboard navigation.
- **`static/css/dashboard.css`**: Dark SOC aesthetic with high-contrast color palette, custom responsive CSS grid, badges, KPI glow borders, and print-ready stylesheet.
- **`static/js/charts.js`**: Pure SVG interactive charting engine. Generates time-series line/area charts with hover metadata and donut charts without external CDN dependencies.
- **`static/js/components.js`**: Modular UI components for toasts, timeline filtering, threat modeling cards, and defensive recommendation views.
- **`static/js/app.js`**: Core client-side state controller managing file uploads, preset selection, dynamic tab switching, and report export dispatchers.

### 2.2. Backend Business Logic (`app/`)
- **`app/server.py`**: Multi-threaded HTTP server based on Python 3.12 standard library. Provides CORS support, static file delivery, multipart file parsing, and RESTful routing.
- **`app/config.py`**: Runtime configuration, path resolution, and analysis session state management.
- **`app/models/schemas.py`**: Strongly typed data contracts utilizing Python `@dataclass` for zero-overhead validation and JSON serialization.

### 2.3. Security Analysis Engine (`app/core/`)
- **`app/core/parser.py`**:
  - Validates CSV structure and column headers against alias dictionaries (`timestamp`, `source_ip`, `username`, `status`, `user_agent`, `failure_reason`).
  - Implements RFC 5737 and IPv4/IPv6 address parsing.
  - Detects duplicate records, malformed lines, missing fields, and unparseable dates without interrupting processing.
- **`app/core/analyzer.py`**:
  - Computes normal baseline failure rates (excluding isolated attack clusters).
  - Determines diurnal usage peaks and off-hours nocturnal deviations (23:00 to 06:00).
  - Synthesizes hourly time-series buckets for visualization.
- **`app/core/clustering.py`**:
  - Implements sliding-window cluster detection (15-minute sliding frames).
  - Detects:
    1. **Targeted Brute-Force**: $\ge 5$ failures focused on $\le 3$ accounts with velocity exceeding baseline.
    2. **Horizontal Password Spray**: Single IP attempting uniform failures across $\ge 4$ unique user accounts.
    3. **Distributed Credential Stuffing**: $\ge 3$ distinct documentation IPs targeting identical usernames.
    4. **Off-Hours Anomaly**: Nocturnal failure spikes outside standard academic schedule.
- **`app/core/mistake_classifier.py`**:
  - Evaluates inter-arrival intervals and outcome sequences.
  - **User Mistake**: 1–3 failed attempts followed by `SUCCESS` within normal human typing latency ($> 2.0$s).
  - **Suspicious Attack**: $\ge 4$ sustained failures without success, sub-second automated velocities ($< 1.5$s), or spray across multiple identities.
- **`app/core/threat_model.py`**:
  - Formulates structured 6-step threat modeling scenarios dynamically linked to observed evidence and CVSS v3.1 base scores.
- **`app/core/recommendations.py`**:
  - Formulates actionable defensive engineering controls (Leaky bucket rate limiting, progressive account lockout, WebAuthn MFA, ECS JSON logging, and SIEM alerting rules).
  - Explicitly segregates **Observed Evidence** from **Inferred Risk**.
- **`app/core/report_generator.py`**:
  - Assembles NIST SP 800-61r2 incident reports with formal authorization attestations, technical evidence tables, impact assessments, reproducible verification steps, and retest results.
