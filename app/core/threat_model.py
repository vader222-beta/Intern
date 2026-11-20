from typing import List, Dict, Any
from app.models.schemas import ThreatModelItem, BaselineMetrics, AttackCluster

def generate_threat_models(baseline: BaselineMetrics, clusters: List[AttackCluster]) -> List[ThreatModelItem]:
    threats: List[ThreatModelItem] = []

    # Count observed attack types
    has_brute_force = any(c.cluster_type == "TARGETED_BRUTE_FORCE" for c in clusters)
    has_spray = any(c.cluster_type == "PASSWORD_SPRAY" for c in clusters)
    has_stuffing = any(c.cluster_type == "CREDENTIAL_STUFFING" for c in clusters)
    has_critical = any(c.severity == "CRITICAL" for c in clusters)

    # Threat 1: High-Velocity Targeted Brute-Force / Credential Guessing
    bf_clusters = [c for c in clusters if c.cluster_type == "TARGETED_BRUTE_FORCE"]
    bf_evidence = f"Observed {len(bf_clusters)} active brute force cluster(s) targeting accounts." if bf_clusters else f"Observed failure rate of {baseline.failure_rate_percent:.1f}% ({baseline.failed_attempts} total failures)."
    if bf_clusters:
        c0 = bf_clusters[0]
        bf_evidence += f" Peak velocity: {c0.velocity_attempts_per_minute} attempts/min from IP {c0.source_ip} against target(s) {', '.join(c0.target_users[:3])}."

    threats.append(
        ThreatModelItem(
            id="TM-01-BRUTEFORCE",
            category="Authentication Bypass / Credential Exhaustion",
            cvss_score=8.1 if has_brute_force else 6.5,
            asset_and_owner="Student Identity & Portal Session Service (Owner: University IT Security Operations / Student Records Office)",
            trust_boundary_and_entry_point="Untrusted External Network / DMZ boundary -> Public HTTPS Login Endpoint (`POST /api/v1/auth/login`)",
            threat_scenario_and_precondition=(
                "Threat Scenario: An unauthenticated external adversary uses automated dictionary attack tools (e.g., Hydra/Burp Intruder) "
                "to guess passwords for known student matriculation IDs. Precondition: Public network reachability to authentication API; "
                "absence of progressive per-account lockout delays or CAPTCHA after threshold failures."
            ),
            existing_control_and_evidence=(
                f"Existing Control: Static password validation with server-side hashing (bcrypt). "
                f"Observed Evidence: {bf_evidence} Authentication logs record unthrottled consecutive failures without HTTP 429 Too Many Requests response."
            ),
            risk_rating_with_rationale=(
                f"Risk Rating: {'CRITICAL (CVSS 8.1 - CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N)' if has_brute_force else 'HIGH (CVSS 6.5)'}. "
                "Rationale: Automated tooling exploits the lack of ingress rate limiting to test hundreds of common credentials, "
                "leading to full unauthorized account takeover and potential FERPA student privacy data breaches."
            ),
            recommended_mitigation_and_verification_step=(
                "Mitigation: Implement Leaky Bucket IP/User rate limiting (maximum 5 attempts per 15-minute rolling window), "
                "exponential backoff delays (2s, 4s, 8s), and temporary account lockout with out-of-band notification. "
                "Verification Step: Execute local defensive load script emitting 10 rapid failed login requests; "
                "verify that request 6 receives HTTP status 429 'Too Many Requests' with 'Retry-After: 900' header and account enters locked state."
            )
        )
    )

    # Threat 2: Horizontal Password Spraying
    spray_clusters = [c for c in clusters if c.cluster_type == "PASSWORD_SPRAY"]
    spray_evidence = (
        f"Detected {len(spray_clusters)} password spray cluster(s). Single IP sprayed {len(spray_clusters[0].target_users)} student IDs with uniform password candidates."
        if spray_clusters else "Absence of IP-level velocity throttling permits distributed account sweeps."
    )

    threats.append(
        ThreatModelItem(
            id="TM-02-SPRAY",
            category="Horizontal Credential Spraying",
            cvss_score=7.5 if has_spray else 5.8,
            asset_and_owner="Campus Active Directory / LDAP Identity Federation (Owner: Enterprise Infrastructure Team)",
            trust_boundary_and_entry_point="External Internet Boundary -> Edge Web Application Firewall (WAF) -> Reverse Proxy -> Authentication Microservice",
            threat_scenario_and_precondition=(
                "Threat Scenario: Attacker tests a single common campus password (e.g. 'Student2026!', 'CampusPortal123') across thousands of distinct student IDs, "
                "deliberately keeping attempt counts per account below standard lockout thresholds (1 attempt per account per 30 minutes). "
                "Precondition: Predictable student username enumeration scheme (e.g., student ID numbers or firstname.lastname)."
            ),
            existing_control_and_evidence=(
                f"Existing Control: Traditional per-account lockout counters (which reset or do not trigger on low-frequency single-account queries). "
                f"Observed Evidence: {spray_evidence}"
            ),
            risk_rating_with_rationale=(
                f"Risk Rating: {'HIGH (CVSS 7.5 - CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N)' if has_spray else 'MEDIUM (CVSS 5.8)'}. "
                "Rationale: Password spraying evades traditional per-user lockouts, allowing stealthy broad-spectrum compromise across student bodies."
            ),
            recommended_mitigation_and_verification_step=(
                "Mitigation: Deploy global cross-account IP anomaly heuristics (flagging any IP addressing > 5 distinct usernames within 1 hour); "
                "mandate Multi-Factor Authentication (FIDO2 / TOTP) for all student accounts; block commonly used and compromised passwords via HaveIBeenPwned API list. "
                "Verification Step: Synthesize a horizontal spray against 10 test student accounts from single localhost client; "
                "verify SIEM generates high-priority SecOps alert and IP is throttled globally."
            )
        )
    )

    # Threat 3: Credential Stuffing & Botnet Replay
    threats.append(
        ThreatModelItem(
            id="TM-03-STUFFING",
            category="Credential Stuffing / Botnet Replay",
            cvss_score=7.8 if has_stuffing else 6.2,
            asset_and_owner="Student Academic & Financial Aid Database (Owner: Registrar & Financial Systems Administrator)",
            trust_boundary_and_entry_point="Multi-IP Distributed Ingress -> Campus API Gateway (`/api/v1/auth/login`)",
            threat_scenario_and_precondition=(
                "Threat Scenario: Adversaries utilize leaked breach dumps from external third-party services, replaying email/password pairs "
                "across the student portal using rotating proxy networks (documentation/residential IP ranges). "
                "Precondition: Students reusing personal credentials for university portal access; absence of device fingerprinting."
            ),
            existing_control_and_evidence=(
                f"Existing Control: User-Agent header logging. "
                f"Observed Evidence: Detected {baseline.unique_source_ips} unique source IPs across {baseline.total_attempts} authentication attempts. "
                f"Suspicious activity indicators: {baseline.suspicious_indicator_count} anomalies."
            ),
            risk_rating_with_rationale=(
                "Risk Rating: HIGH (CVSS 7.8 - CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N). "
                "Rationale: Password reuse between commercial services and campus accounts is statistically prevalent (~60%), "
                "creating high probability of unauthorized access without triggering single-IP alarms."
            ),
            recommended_mitigation_and_verification_step=(
                "Mitigation: Implement mandatory Multi-Factor Authentication (WebAuthn/Passkeys or TOTP), bot management with behavioral analysis, "
                "and password change notifications sent to registered backup emails. "
                "Verification Step: Replay mock breached credential against test account with 2FA enabled; verify authentication fails at second factor challenge."
            )
        )
    )

    # Threat 4: Insufficient Audit Logging & Incident Attribution Blind Spots
    threats.append(
        ThreatModelItem(
            id="TM-04-AUDITLOG",
            category="Security Logging and Monitoring Deficiencies (OWASP A09:2021)",
            cvss_score=6.3,
            asset_and_owner="Security Operations Center (SOC) Log Pipeline & Forensic SIEM (Owner: SOC Lead / Cyber Defense Team)",
            trust_boundary_and_entry_point="Application Runtime -> Standard Out / Flat File System -> Central Syslog Collector",
            threat_scenario_and_precondition=(
                "Threat Scenario: Malicious actor performs low-and-slow probing or account tampering. Forensic investigation is hindered "
                "because logs lack cryptographic non-repudiation, TLS fingerprinting, correlation IDs, or client header integrity checks. "
                "Precondition: Minimalist CSV log schema without JSON structure or correlation tracing."
            ),
            existing_control_and_evidence=(
                "Existing Control: Flat CSV authentication logging recording timestamp, source IP, username, status, user agent. "
                f"Observed Evidence: Total records {baseline.total_attempts}. Log lacks request correlation IDs, session tokens, and geographic/AS origin enrichment."
            ),
            risk_rating_with_rationale=(
                "Risk Rating: MEDIUM (CVSS 6.3 - CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N). "
                "Rationale: Lack of enriched contextual telemetry delays incident triage, prolongs attacker dwell time, and compromises root cause analysis."
            ),
            recommended_mitigation_and_verification_step=(
                "Mitigation: Transition from unstructured/flat CSV logs to structured ECS (Elastic Common Schema) JSON logs; "
                "record HTTP X-Forwarded-For chain, JA3/JA4 TLS fingerprints, session UUIDs, and stream logs via TLS to an immutable, append-only SIEM repository. "
                "Verification Step: Ingest test log into SIEM parser; verify all RFC 5424 syslog fields, correlation IDs, and forensic fields parse with 100% schema compliance."
            )
        )
    )

    return threats
