# SOC Analyst Operation & Defensive Analysis Guide

## 1. Executive Summary & Purpose

The **Cybersecurity Defensive Analysis Lab** is a dedicated Security Operations Center (SOC) analysis dashboard and forensic investigation platform built to defend university student authentication systems. It provides defensive security engineers with automated tools to:

- Parse and sanitize raw CSV authentication logs.
- Calculate diurnal usage baselines and normal student failure ratios.
- Correlate isolated events into cohesive multi-attempt incident clusters.
- Differentiate benign student typographical errors from targeted dictionary attacks and credential sprays.
- Reconstruct chronological incident timelines with forensic notes.
- Map threats to a formal 6-section Threat Model and MITRE ATT&CK techniques.
- Formulate practical, layered defensive engineering controls.
- Generate and export formal NIST SP 800-61 Rev. 2 compliant incident reports.

---

## 2. Core Modules & Operational Walkthrough

### Module A: Security Dashboard
Upon accessing `http://127.0.0.1:8000/`, the Security Dashboard presents real-time defensive telemetry:

1. **KPI Telemetry Cards**:
   - **Total Attempts**: Cumulative count of parsed authentication events in the loaded dataset.
   - **Successful Logins**: Confirmed legitimate authentications with corresponding percentage rate.
   - **Failed Logins**: Authentication rejections with precise failure rate percentage.
   - **Suspicious Indicators**: Aggregated count of events participating in attack clusters or anomalous bursts.
   - **Unique Source IPs**: Distinct client IP origins (constrained to RFC 5737 documentation and private ranges).
   - **Attack Clusters**: Count of identified malicious campaigns requiring triage.

2. **Interactive Visualizations**:
   - **Authentication Activity Over Time**: Hourly time-series plot comparing total request volume, successful logins, failed attempts, and high-velocity suspicious bursts. Hover markers pinpoint moments of active attack clustering.
   - **Incident Severity Distribution**: High-contrast donut chart illustrating the proportion of Critical, High, Medium, Low, and Informational events.

3. **Origin & Target Profiling Tables**:
   - **Top Source IP Addresses**: Displays request volume, total failures, unique targeted accounts, and automatic anomalous/nominal tags.
   - **Top Targeted Accounts**: Identifies accounts subjected to high-frequency failed attempts (e.g. `admin_portal`, `sarah.jenkins`).

4. **Recent Correlated Security Incidents**:
   - High-priority SOC alerts presenting incident IDs, duration, request velocity (req/min), origin IPs, and key technical indicators.

---

### Module B: Authentication Log Analyzer & Ingestion Engine
Allows analysts to upload custom CSV logs or load preconfigured scenario datasets with a single click.

1. **Ingestion & Validation**:
   - **Drag-and-Drop Dropzone**: Accepts `.csv` and `.txt` log files. Supports varied column schemas (e.g., `timestamp`, `source_ip`, `username`, `status`, `user_agent`, `failure_reason`).
   - **Data Quality & Sanitization**:
     - Accurately identifies and isolates malformed rows (invalid column counts, unparseable timestamp formats, non-RFC compliant IP formats).
     - Identifies and deduplicates duplicate records.
     - Quantifies missing fields and missing header elements without terminating execution.

2. **Baseline Telemetry Formulation**:
   - Establishes normal diurnal academic activity patterns (07:00 to 22:59).
   - Quantifies off-hours nocturnal activity (23:00 to 06:59).
   - Calculates the **Normal User Baseline Failure Rate** (typically 4.0%–8.0% for benign human typing errors) by isolating and excluding malicious IP burst volumes.

3. **User Mistake vs. Malicious Attack Differentiator**:
   - Evaluates each user session using inter-arrival latency and outcome progression:
     - **Likely User Mistake**: 1 to 3 failed attempts resolved by a successful login within normal human response times ($> 2.0$ seconds).
     - **Suspicious / Attack**: $\ge 4$ sustained consecutive failures without resolution, sub-second tool velocity ($< 1.5$ seconds), or horizontal sweeping across multiple accounts.

---

### Module C: Chronological Incident Timeline
Provides a granular, searchable investigation interface:

- **Filter Controls**:
  - **Severity Filter**: Filter by `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`, or `ALL`.
  - **Auth Outcome**: Filter by `SUCCESS`, `FAILURE`, `LOCKED`, or `ALL`.
  - **Event Type**: Filter by attack typology (`BRUTE_FORCE_ATTEMPT`, `PASSWORD_SPRAY_PROBE`, `CREDENTIAL_STUFFING_PROBE`, `OFF_HOURS_FAILURE`, `SUCCESS_AFTER_BURST`, `RESOLVED_USER_RECOVERY`, `NOMINAL_LOGIN`).
  - **Full-Text Telemetry Search**: Instant real-time filtering across source IP addresses, targeted usernames, and investigation notes.
- **Forensic Correlation**: Displays attempt sequencing, correlated cluster IDs (`INC-BRUTE-001`, `INC-SPRAY-001`), and analyst notes.

---

### Module D: Structured 6-Step Threat Modelling
Implements the required structured framework:

1. **Asset and Owner**: Identifies critical student database assets, identity federations, and departmental owners.
2. **Trust Boundary and Entry Point**: Maps perimeter boundaries (Public Internet $\rightarrow$ Campus DMZ $\rightarrow$ Login API).
3. **Threat Scenario and Precondition**: Details adversary motivations, attack preconditions, and MITRE ATT&CK references.
4. **Existing Control and Evidence**: Documents current defensive controls alongside exact telemetry evidence from the ingested logs.
5. **Risk Rating with Rationale**: Assigns formal CVSS v3.1 base scores and qualitative ratings with technical impact justifications.
6. **Recommended Mitigation & Verification Step**: Outlines defensive countermeasures and reproducible local verification commands.

---

### Module E: Defensive Security Recommendations
Presents layered engineering controls that clearly separate **Observed Evidence** (factual telemetry) from **Inferred Risk** (potential exploitation consequences):

1. **Ingress Leaky Bucket Rate Limiting**: Multi-tier throttling at the reverse proxy (10 req/min/IP and 5 attempts/15 min/username).
2. **Progressive Account Lockout Policies**: Exponential backoff freezes (15 min $\rightarrow$ 60 min) with out-of-band email unlock verification.
3. **Phishing-Resistant MFA**: WebAuthn/FIDO2 Passkeys and RFC 6238 TOTP to neutralize credential theft.
4. **Telemetry Modernization (ECS JSON)**: Migration from flat CSV to Elastic Common Schema JSON with correlation UUIDs and TLS JA3 fingerprints.
5. **Real-Time SIEM Detection Rules**: Automated alert triggers for brute force velocity, horizontal account sweeping, and nocturnal spikes.

---

### Module F: Structured Incident Report Generator
Generates comprehensive formal incident documentation:

- **Compliance Attestation**: Explicit statement confirming all testing was performed in an owned, authorized local lab environment using documentation IP ranges.
- **Scope & Methodology**: Formal investigation scope and NIST SP 800-61r2 methodology.
- **Detailed Findings**: Technical evidence, affected components, confidentiality/integrity/availability impact, reproducible verification steps, recommended remediation, and retest results.
- **Multi-Format Export**:
  - **Markdown (`.md`)**: Direct download for documentation repositories and GitHub/GitLab.
  - **JSON (`.json`)**: Machine-readable export for SIEM ingestion and ticketing systems.
  - **Printable HTML**: Complete, formatted printable executive report.
