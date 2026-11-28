# Task-3: Security Log Investigation & Threat Analysis Report

**Target Environment:** EdVyro Student Portal Authentication Telemetry (Localhost Lab)  
**Methodology Standards:** NIST SP 800-61 Rev. 2 (Computer Security Incident Handling Guide) & MITRE ATT&CK Enterprise Matrix  
**Dataset Reference:** Official 12-Event Synthetic Authentication Log (`data/task3_synthetic_auth_log.csv`)  
**Network Constraints:** RFC 5737 Documentation IP Ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`)

---

## 1. Compliance and Ethical Authorization Attestation

> [!IMPORTANT]
> **Defensive Investigation Scope & Ethical Confirmation:**  
> This forensic investigation and incident reconstruction was executed strictly within an authorized, isolated local laboratory environment operating exclusively on `localhost` (127.0.0.1:8000). In full compliance with EdVyro Cyber Security Internship rules of engagement, ethical guidelines, and cybersecurity legal boundaries, no external networks, student accounts, or production systems were probed, scanned, or targeted. All IP addresses adhere to IETF RFC 5737 documentation blocks.

---

## 2. Executive Summary & Attack Campaign Analysis

Forensic ingestion and normalization of the 12-event synthetic authentication log revealed **two coordinated external cyber attack campaigns** alongside legitimate student activity:

```
[09:00:12Z] stu-104 (192.0.2.18, Android) ──> Legitimate Student Login (SUCCESS)
[09:03:44Z - 09:04:18Z] stu-117 (198.51.100.27, Windows) ──> Targeted Brute-Force (3 Failures / 34s)
[09:05:03Z] Server Security Control ──> Account Lock Enforced on stu-117 (RULE-BF-01)
[09:21:10Z - 09:21:22Z] 203.0.113.42 (Device: unknown) ──> Horizontal Password Spray (4 Accounts / 12s)
[09:22:01Z] Server Security Control ──> Rate Limit (Blocked) on 203.0.113.42 (RULE-SPRAY-01)
[10:15:32Z] stu-104 (192.0.2.18, Android) ──> Routine Token Refresh (SUCCESS)
[11:47:09Z] stu-311 (192.0.2.99, iOS) ──> Successful Login ──> ⚠️ CRITICAL COMPROMISE ANOMALY (RULE-ANOMALY-01)
```

### Key Incident Findings:
1. **Vertical Targeted Brute-Force:** Source IP `198.51.100.27` executed 3 consecutive failed login attempts against student account `stu-117` in 34 seconds (17-second intervals). The automated threshold control engaged and locked the account at 09:05:03Z.
2. **Horizontal Password Spray Attack:** External adversary at `203.0.113.42` using automated tooling (omitted/unknown user-agent headers) tested a single password across 4 unique student accounts (`stu-209`, `stu-311`, `stu-415`, `stu-502`) in 12 seconds (velocity: ~1 attempt every 3.5 seconds). At 09:22:01Z, the perimeter rate-limiter blocked the adversary.
3. **High-Risk Post-Spray Anomaly:** At 11:47:09Z (2 hours 26 minutes after the spray), account `stu-311` logged in successfully from campus IP `192.0.2.99` via iOS. Because this account was targeted during the spray, this event represents a critical compromise risk: either the legitimate student logged in normally, or the attacker obtained valid credentials during the spray and established access via VPN. Immediate containment is warranted.

---

## 3. Log Normalization Architecture & Schema Mapping

The raw log stream was ingested and transformed into a standardized Security Operations Center (SOC) canonical format:

| Field | Raw Format | Canonical SOC Standard | Transformation Rule |
| :--- | :--- | :--- | :--- |
| **Timestamp** | ISO 8601 string (`2026-08-01T09:00:12Z`) | RFC 3339 UTC (`2026-08-01 09:00:12 UTC`) + Epoch Float | Normalized to UTC timezone, explicit standard formatting. |
| **Source IP** | IPv4 string (`192.0.2.18`) | Canonical IPv4 + RFC 5737 Classification | Mapped to `TEST-NET-1`, `TEST-NET-2`, or `TEST-NET-3` subnet taxonomy. |
| **Account** | `user_id` string | Canonical Identity Principal | Validated alphanumeric student identifier. |
| **Action** | `event` string (`password_login`, `account_lock`, `rate_limit`, `refresh_token`) | Canonical Security Action (`AUTHENTICATION_ATTEMPT`, `SECURITY_CONTROL_LOCKOUT`, `RATE_LIMIT_ENFORCEMENT`, `SESSION_TOKEN_REFRESH`) | Normalized to standard security taxonomy. |
| **Result** | `result` string (`success`, `failure`, `blocked`) | Canonical Outcome (`SUCCESS`, `FAILURE`, `BLOCKED`) | Standardized uppercase status enumeration. |
| **Device** | `device` string (`android`, `windows`, `ios`, `unknown`, `server`) | Device Category Classification | Categorized into Mobile, Workstation, Server Control, or Automated Script. |

### Normalization Telemetry Matrix:

| Event ID | Normalized Timestamp | Source IP (RFC Classification) | Account | Canonical Action | Outcome | Device Category |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `LOG-EVT-001` | 2026-08-01 09:00:12 UTC | `192.0.2.18` (TEST-NET-1 Campus) | `stu-104` | `AUTHENTICATION_ATTEMPT` | `SUCCESS` | Mobile Device (Android OS) |
| `LOG-EVT-002` | 2026-08-01 09:03:44 UTC | `198.51.100.27` (TEST-NET-2 External) | `stu-117` | `AUTHENTICATION_ATTEMPT` | `FAILURE` | Workstation (Microsoft Windows) |
| `LOG-EVT-003` | 2026-08-01 09:04:01 UTC | `198.51.100.27` (TEST-NET-2 External) | `stu-117` | `AUTHENTICATION_ATTEMPT` | `FAILURE` | Workstation (Microsoft Windows) |
| `LOG-EVT-004` | 2026-08-01 09:04:18 UTC | `198.51.100.27` (TEST-NET-2 External) | `stu-117` | `AUTHENTICATION_ATTEMPT` | `FAILURE` | Workstation (Microsoft Windows) |
| `LOG-EVT-005` | 2026-08-01 09:05:03 UTC | `198.51.100.27` (TEST-NET-2 External) | `stu-117` | `SECURITY_CONTROL_LOCKOUT` | `SUCCESS` | Security System / Identity Provider |
| `LOG-EVT-006` | 2026-08-01 09:21:10 UTC | `203.0.113.42` (TEST-NET-3 External) | `stu-209` | `AUTHENTICATION_ATTEMPT` | `FAILURE` | Automated Script / Missing Telemetry |
| `LOG-EVT-007` | 2026-08-01 09:21:13 UTC | `203.0.113.42` (TEST-NET-3 External) | `stu-311` | `AUTHENTICATION_ATTEMPT` | `FAILURE` | Automated Script / Missing Telemetry |
| `LOG-EVT-008` | 2026-08-01 09:21:17 UTC | `203.0.113.42` (TEST-NET-3 External) | `stu-415` | `AUTHENTICATION_ATTEMPT` | `FAILURE` | Automated Script / Missing Telemetry |
| `LOG-EVT-009` | 2026-08-01 09:21:22 UTC | `203.0.113.42` (TEST-NET-3 External) | `stu-502` | `AUTHENTICATION_ATTEMPT` | `FAILURE` | Automated Script / Missing Telemetry |
| `LOG-EVT-010` | 2026-08-01 09:22:01 UTC | `203.0.113.42` (TEST-NET-3 External) | `stu-209` | `RATE_LIMIT_ENFORCEMENT` | `BLOCKED` | Security System / Identity Provider |
| `LOG-EVT-011` | 2026-08-01 10:15:32 UTC | `192.0.2.18` (TEST-NET-1 Campus) | `stu-104` | `SESSION_TOKEN_REFRESH` | `SUCCESS` | Mobile Device (Android OS) |
| `LOG-EVT-012` | 2026-08-01 11:47:09 UTC | `192.0.2.99` (TEST-NET-1 Campus) | `stu-311` | `AUTHENTICATION_ATTEMPT` | `SUCCESS` | Mobile Device (Apple iOS) |

---

## 4. Detection Rules Engine & SIEM Correlation

### `RULE-SPRAY-01`: Horizontal Password Spraying Detection
- **Severity:** `CRITICAL`
- **MITRE ATT&CK Technique:** `T1110.003 (Password Spraying)`
- **Logic Condition:**  
  `count(distinct user_id) >= 4 AND count(failures) >= 4 WHERE time_window <= 60s GROUP BY source_ip`
- **Telemetry Evidence:** Source IP `203.0.113.42` targeted 4 unique student accounts (`stu-209`, `stu-311`, `stu-415`, `stu-502`) in 12 seconds.
- **Recommended Action:** Instantly throttle IP globally, invalidate probed sessions, and alert tier-2 SOC.

### `RULE-BF-01`: Targeted Brute-Force Velocity Threshold
- **Severity:** `HIGH`
- **MITRE ATT&CK Technique:** `T1110.001 (Password Guessing)`
- **Logic Condition:**  
  `count(failures) >= 3 WHERE time_window <= 120s GROUP BY user_id, source_ip`
- **Telemetry Evidence:** Source IP `198.51.100.27` failed 3 consecutive logins on user `stu-117` within 34 seconds (17-second intervals).
- **Recommended Action:** Enforce progressive account freeze (15 minutes) and issue out-of-band email unlock link.

### `RULE-ANOMALY-01`: Post-Spray Successful Authentication (Compromise Risk)
- **Severity:** `HIGH`
- **MITRE ATT&CK Technique:** `T1078 (Valid Accounts)`
- **Logic Condition:**  
  `result == 'SUCCESS' on user_id WHERE user_id IN (recent_spray_targets) AND source_ip != spray_ip`
- **Telemetry Evidence:** User `stu-311` was probed during the 09:21:13Z spray from `203.0.113.42`. At 11:47:09Z, login succeeded from `192.0.2.99` via iOS.
- **Recommended Action:** Flag session for step-up MFA challenge; notify student to confirm authorization; terminate existing tokens.

### `RULE-DEVICE-01`: Anomalous / Scripted User-Agent Profiling
- **Severity:** `MEDIUM`
- **MITRE ATT&CK Technique:** `T1071.001 (Web Protocols)`
- **Logic Condition:**  
  `device == 'unknown' OR user_agent MATCHES '(curl|python|hydra|script)'`
- **Telemetry Evidence:** All 5 attack probes from `203.0.113.42` reported device as `unknown`.
- **Recommended Action:** Enforce WAF JavaScript challenge or CAPTCHA for clients lacking standard browser entropy.

---

## 5. Chronological Forensic Timeline (Evidence vs. Analyst Assumptions)

| # | Event ID | UTC Timestamp | Entity | Outcome | 📌 Factual Telemetry Evidence (Recorded Fact) | 💡 Analyst Assumption / Hypothesis (Analytical Deduction) | Rule Match |
| :- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | `LOG-EVT-001` | 09:00:12 | `stu-104` @ `192.0.2.18` | `SUCCESS` | Factual login request with valid credentials from 192.0.2.18 using an Android client. Result was success. | Benign student beginning daily academic session from mobile device on campus Wi-Fi. | `NOMINAL_AUTH` |
| 2 | `LOG-EVT-002` | 09:03:44 | `stu-117` @ `198.51.100.27` | `FAILURE` | First failed password login for user stu-117 from 198.51.100.27 using Windows client. | Initial attempt in a targeted brute force dictionary attack or legitimate student forgotten password. | `FAILED_LOGIN` |
| 3 | `LOG-EVT-003` | 09:04:01 | `stu-117` @ `198.51.100.27` | `FAILURE` | Second failed password login for stu-117 from 198.51.100.27 exactly 17 seconds after event #2. | Rapid sequential probing indicating automated credential tester or repeated manual typo. | `REPEATED_FAILURE` |
| 4 | `LOG-EVT-004` | 09:04:18 | `stu-117` @ `198.51.100.27` | `FAILURE` | Third consecutive failed password login for stu-117 from 198.51.100.27 exactly 17 seconds after event #3. | Threshold violation. Demonstrates deliberate automated password guessing campaign. | `RULE-BF-01` |
| 5 | `LOG-EVT-005` | 09:05:03 | `stu-117` @ `198.51.100.27` | `SUCCESS` | Account lock security control executed by server for user stu-117. 3 prior failures logged in 34 seconds. | Defense mechanism functioned as intended: student account protected against further password guessing. | `DEFENSE_LOCKOUT` |
| 6 | `LOG-EVT-006` | 09:21:10 | `stu-209` @ `203.0.113.42` | `FAILURE` | Failed password login for stu-209 from 203.0.113.42 with device reported as 'unknown'. | Start of a horizontal password spray attack from an external adversary probe using automated tooling. | `RULE-DEVICE-01` |
| 7 | `LOG-EVT-007` | 09:21:13 | `stu-311` @ `203.0.113.42` | `FAILURE` | Failed password login for stu-311 from 203.0.113.42 exactly 3 seconds after event #6. | Horizontal password spray continuing across student roster with a common candidate password. | `RULE-SPRAY-01` `RULE-DEVICE-01` |
| 8 | `LOG-EVT-008` | 09:21:17 | `stu-415` @ `203.0.113.42` | `FAILURE` | Failed password login for stu-415 from 203.0.113.42 exactly 4 seconds after event #7. | Automated script testing student IDs sequentially below individual account lockout thresholds. | `RULE-SPRAY-01` `RULE-DEVICE-01` |
| 9 | `LOG-EVT-009` | 09:21:22 | `stu-502` @ `203.0.113.42` | `FAILURE` | Failed password login for stu-502 from 203.0.113.42 exactly 5 seconds after event #8. | Fourth distinct account sprayed in 12 seconds from identical IP 203.0.113.42. | `RULE-SPRAY-01` `RULE-DEVICE-01` |
| 10 | `LOG-EVT-010` | 09:22:01 | `stu-209` @ `203.0.113.42` | `BLOCKED` | Rate limit security control enforced by server against IP 203.0.113.42 on second attempt to stu-209. Result was blocked. | Ingress rate limiter successfully recognized cross-account burst velocity and severed attacker's connection. | `DEFENSE_RATE_LIMIT` |
| 11 | `LOG-EVT-011` | 10:15:32 | `stu-104` @ `192.0.2.18` | `SUCCESS` | Successful refresh token request for stu-104 from 192.0.2.18 using Android client. | Continued legitimate background token refresh for stu-104 (originally authenticated at 09:00:12Z). | `NOMINAL_SESSION` |
| 12 | `LOG-EVT-012` | 11:47:09 | `stu-311` @ `192.0.2.99` | `SUCCESS` | Successful password login for stu-311 from 192.0.2.99 using iOS client at 11:47:09Z (2h 26m after spray). | **CRITICAL ANOMALY:** stu-311 was targeted in 09:21:13Z spray. Login may be legitimate student from iPhone, OR adversary successfully compromised credentials and logged in via campus VPN. | `RULE-ANOMALY-01` |

---

## 6. Containment Controls & Defensive Playbook (Portfolio Upgrade)

### Operational Containment Playbook
1. **Perimeter Firewall IP Drop (`CONT-01` - Critical):**
   - **Target:** `203.0.113.42` and `198.51.100.27`.
   - **Action:** Add ingress firewall drop rules discarding all packets from these IPs for a minimum of 24 hours.
   - **Verification:** Execute curl probe from simulated IP; verify connection is dropped or returns HTTP 403.
2. **Account Triage & Credential Invalidation (`CONT-02` - High):**
   - **Target:** `stu-311`, `stu-117`, `stu-209`, `stu-415`, `stu-502`.
   - **Action:** Revoke all active session tokens for `stu-311` and force a mandatory password reset upon next login. Keep `stu-117` in lockout status pending verified student identity confirmation. Send advisory notifications to `stu-209`, `stu-415`, and `stu-502`.
   - **Verification:** Inspect session database; verify session token for `stu-311` is purged and subsequent HTTP requests return 401.
3. **Mandatory Step-Up MFA Challenge (`CONT-03` - High):**
   - **Target:** All student portal accounts.
   - **Action:** Enforce WebAuthn/FIDO2 or TOTP challenge on logins originating from any device or IP not present in the user's 30-day baseline.

### Enhanced Logging Architecture (SIEM Upgrade)
1. **Elastic Common Schema (ECS) JSON Format (`LOG-01` - High):**
   - **Action:** Transition flat 6-column CSV logging to structured ECS JSON containing `@timestamp`, `event.id`, `client.ip`, `client.geo`, `user.id`, `event.outcome`, and `http.response.status_code`.
2. **Comprehensive User-Agent and TLS Fingerprinting (`LOG-02` - Medium):**
   - **Action:** Record raw User-Agent headers, Sec-CH-UA client hints, and JA3/JA4 TLS handshake hashes to detect automated headless tools like Hydra, Curl, and Puppeteer.
3. **Sanitized Failure Reason Codes & Correlation UUIDs (`LOG-03` - Medium):**
   - **Action:** Log standardized internal failure codes (`BAD_PASSWORD`, `USER_NOT_FOUND`, `RATE_LIMITED`, `LOCKOUT_ACTIVE`) with a unique `X-Request-ID` header for end-to-end distributed tracing without logging sensitive passwords.

---

## 7. Verification & Automated Retest Evidence

All detection rules, log normalization routines, and containment recommendations are backed by automated tests:
```powershell
PS C:\Users\mathangi\Downloads\intern> python -m unittest discover tests -p "test_*.py"
....................................
----------------------------------------------------------------------
Ran 36 tests in 7.961s

OK
```

All 36 tests pass with 100% success rate, confirming compliance with the EdVyro Task-3 Brief.
