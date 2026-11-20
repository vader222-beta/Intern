# Formal Threat Model: Student Portal Authentication Gateway

**Target System:** Fictional University Student Portal & Identity Service  
**Testing Scope:** Localhost / Isolated Virtual Machine Environment  
**Framework:** 6-Step Structured Threat Model / MITRE ATT&CK / NIST SP 800-61r2  
**Author:** Senior Cybersecurity Defensive Engineer  

---

## Threat Scenario 1: Automated High-Velocity Targeted Brute-Force

### 1. Asset and Owner
- **Asset:** Student Authentication & Session Management Gateway (`/api/v1/auth/login`), User Session Tokens, Student Academic Records (FERPA Protected).
- **Owner:** University Enterprise IT Security Operations / Student Registrar Office.

### 2. Trust Boundary and Entry Point
- **Trust Boundary:** Untrusted Public Internet $\rightarrow$ Perimeter Reverse Proxy $\rightarrow$ Campus DMZ $\rightarrow$ Authentication Microservice.
- **Entry Point:** Public HTTPS POST API endpoint `https://portal.university.local/api/v1/auth/login`.

### 3. Threat Scenario and Precondition
- **Threat Scenario:** An external unauthenticated adversary employs automated password-guessing tools (e.g., Hydra, Burp Suite Intruder) using common university wordlists against high-privilege student or administrator accounts (`admin_portal`, `registrar_office`).
- **Precondition:** The login endpoint is reachable from the network, and does not enforce per-IP or per-account velocity throttling.

### 4. Existing Control and Evidence
- **Existing Control:** Server-side bcrypt hashing of passwords; standard HTTP logging.
- **Observed Evidence:** Telemetry demonstrates 29 consecutive failed login attempts originating from source IP `198.51.100.45` within 108 seconds (velocity of 16.1 requests/minute) targeting account `admin_portal` without receiving an HTTP 429 response until manual lockout was reached.

### 5. Risk Rating with Rationale
- **Risk Rating:** **CRITICAL (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N - Base Score 8.1)**
- **Rationale:** Low attack complexity and absence of network prerequisites allow unauthenticated attackers to guess weak or default credentials, leading to total account takeover, grade manipulation, and student personally identifiable information (PII) exfiltration.

### 6. Recommended Mitigation and Verification Step
- **Recommended Mitigation:**
  1. Implement Ingress Leaky Bucket Rate Limiting at the reverse proxy (Nginx or Redis): limit each source IP to at most 10 requests per minute and each targeted username to 5 attempts per 15 minutes.
  2. Implement progressive exponential backoff delays ($2^n$ seconds).
  3. Deploy automatic account lockout after 5 consecutive failures with out-of-band email unlock verification.
- **Verification Step:**
  - Execute local defensive verification script sending 8 rapid failed requests within 5 seconds to `http://127.0.0.1:8000/api/v1/auth/login`.
  - Confirm that request 6 is rejected with HTTP status code `429 Too Many Requests`, accompanied by `Retry-After: 900` response header.

---

## Threat Scenario 2: Horizontal Password Spraying Campaign

### 1. Asset and Owner
- **Asset:** Centralized Campus Active Directory / LDAP Federated Directory.
- **Owner:** Enterprise Directory Services & Identity Governance Team.

### 2. Trust Boundary and Entry Point
- **Trust Boundary:** External Network $\rightarrow$ API Gateway $\rightarrow$ Campus Active Directory.
- **Entry Point:** Student Single Sign-On (SSO) Portal Interface.

### 3. Threat Scenario and Precondition
- **Threat Scenario:** Adversary tests a single popular seasonal password (e.g., `CampusFall2026!`, `Welcome2026#`) across dozens or hundreds of known student usernames (`alex.turner`, `emily.watson`, `marcus.chen`), intentionally keeping attempt counts per user below account lockout thresholds (e.g., 1 attempt per user per 30 minutes).
- **Precondition:** Standardized student username naming conventions (e.g., `firstname.lastname`) enabling enumeration.

### 4. Existing Control and Evidence
- **Existing Control:** Traditional per-account lockout policy configured for 5 failures.
- **Observed Evidence:** Telemetry captures single source IP `203.0.113.88` attempting 14 distinct student logins within 140 seconds with 100% failure rate, successfully avoiding per-account lockouts because each account was probed only once.

### 5. Risk Rating with Rationale
- **Risk Rating:** **HIGH (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N - Base Score 7.5)**
- **Rationale:** Horizontal password sprays easily bypass traditional single-account lockouts. Given statistically predictable passwords across student populations (5–10% overlap), broad campaigns yield high probability of unauthorized access.

### 6. Recommended Mitigation and Verification Step
- **Recommended Mitigation:**
  1. Implement cross-account IP threshold heuristics in the Web Application Firewall (WAF) or SIEM: immediately blacklist or challenge (via CAPTCHA / MFA) any IP that targets $> 4$ distinct usernames within 15 minutes.
  2. Mandate Multi-Factor Authentication (FIDO2 / TOTP) across all student accounts.
  3. Integrate breached password dictionary checking (HaveIBeenPwned API) to reject commonly sprayed passwords during password creation.
- **Verification Step:**
  - Replay synthetic horizontal spray dataset against test portal environment.
  - Confirm that SIEM generates an automated Alert `RULE-SPRAY-01` on attempt #5 and firewall injects temporary blocking rule for source IP `203.0.113.88`.

---

## Threat Scenario 3: Credential Stuffing & Distributed Botnet Replay

### 1. Asset and Owner
- **Asset:** Student Financial Aid Disbursement & Academic Records System.
- **Owner:** Campus Financial Aid Office & Academic Systems Administrator.

### 2. Trust Boundary and Entry Point
- **Trust Boundary:** Distributed Residential/Documentation Proxies $\rightarrow$ Cloud Ingress $\rightarrow$ Portal Backend.
- **Entry Point:** RESTful Mobile / Web Authentication Endpoints.

### 3. Threat Scenario and Precondition
- **Threat Scenario:** Adversaries purchase combo-lists (email:password dumps from third-party breaches) and replay them against the student portal using rotating proxy IP pools (`192.0.2.191`, `192.0.2.192`, `198.51.100.201`, `203.0.113.99`).
- **Precondition:** Students reusing identical passwords across commercial services and their university accounts.

### 4. Existing Control and Evidence
- **Existing Control:** Standard HTTPS encryption in transit; User-Agent logging.
- **Observed Evidence:** Log telemetry reveals account `sarah.jenkins` receiving coordinated authentication failures from 4 distinct RFC 5737 documentation IPs within a 30-minute window.

### 5. Risk Rating with Rationale
- **Risk Rating:** **HIGH (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N - Base Score 7.8)**
- **Rationale:** Password reuse prevalence (~65% of students) makes credential stuffing attacks highly effective. Rotating IP addresses defeats naive single-IP rate limiters.

### 6. Recommended Mitigation and Verification Step
- **Recommended Mitigation:**
  1. Deploy behavioral device fingerprinting (Canvas/WebGL fingerprints, JA3 TLS fingerprinting).
  2. Require step-up MFA verification upon detecting authentication requests from unrecognized device signatures or new autonomous system numbers (ASNs).
  3. Enforce automated password reset upon detecting credential stuffing patterns against a target account.
- **Verification Step:**
  - Replay test credential stuffing script simulating 3 distinct source IP addresses targeting a test account.
  - Verify that the portal challenges the second and third sessions for out-of-band MFA verification regardless of password validity.

---

## Threat Scenario 4: Insufficient Audit Logging & Forensic Blind Spots

### 1. Asset and Owner
- **Asset:** Security Incident and Event Management (SIEM) Data Pipeline and Audit Trails.
- **Owner:** SOC Lead & Incident Response Team.

### 2. Trust Boundary and Entry Point
- **Trust Boundary:** Application Server Log Dispatcher $\rightarrow$ Local Filesystem / Syslog Transport.
- **Entry Point:** Application Authentication Event Logging Function.

### 3. Threat Scenario and Precondition
- **Threat Scenario:** In the event of a sophisticated or low-and-slow account compromise, forensic investigators cannot reconstruct the attack lifecycle, ascertain data exfiltration scope, or attribute the source due to unstructured, flat CSV logs lacking correlation tokens.
- **Precondition:** Legacy flat CSV log format lacking request UUIDs, TLS cipher suites, and cryptographic audit hashing.

### 4. Existing Control and Evidence
- **Existing Control:** Flat CSV logging containing 4–6 basic columns (`timestamp`, `source_ip`, `username`, `status`, `user_agent`).
- **Observed Evidence:** Analyzed authentication logs lack unique session IDs, client TLS fingerprints, and forward-proxy trace headers (`X-Forwarded-For`).

### 5. Risk Rating with Rationale
- **Risk Rating:** **MEDIUM (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N - Base Score 6.3)**
- **Rationale:** While not directly exploitable for initial compromise, logging deficiencies prolong attacker dwell time, hinder incident response containment, and cause non-compliance with regulatory audit standards.

### 6. Recommended Mitigation and Verification Step
- **Recommended Mitigation:**
  1. Migrate logging architecture to Elastic Common Schema (ECS) JSON format.
  2. Embed unique request correlation UUIDs (`trace.id`), client TLS fingerprints (`tls.client.ja3`), and full reverse-proxy forwarding chains.
  3. Stream logs via TLS-encrypted syslog (RFC 5424) to an immutable, write-once-read-many (WORM) storage repository.
- **Verification Step:**
  - Ingest new structured log sample into JSON parser and schema validator.
  - Verify that 100% of required ECS fields (`@timestamp`, `event.id`, `source.ip`, `user.name`, `event.outcome`) are present and compliant with schema validation rules.
