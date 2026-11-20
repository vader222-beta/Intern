from typing import List
from app.models.schemas import SecurityRecommendation, BaselineMetrics, AttackCluster

def generate_security_recommendations(baseline: BaselineMetrics, clusters: List[AttackCluster]) -> List[SecurityRecommendation]:
    recs: List[SecurityRecommendation] = []

    # 1. Rate Limiting
    bf_clusters = [c for c in clusters if c.cluster_type == "TARGETED_BRUTE_FORCE"]
    max_vel = max([c.velocity_attempts_per_minute for c in clusters], default=0.0)

    recs.append(
        SecurityRecommendation(
            id="REC-01-RATELIMIT",
            category="RATE_LIMITING",
            title="Implement Ingress Leaky Bucket Rate Limiting on Authentication Endpoints",
            observed_evidence=(
                f"Log dataset contains {baseline.failed_attempts} total failures ({baseline.failure_rate_percent:.1f}% error rate). "
                + (f"Peak attack burst reached {max_vel:.1f} requests/minute from source IP {bf_clusters[0].source_ip}." if bf_clusters else "Repeated rapid attempts observed without HTTP 429 throttling.")
            ),
            inferred_risk=(
                "Unrestricted authentication velocity enables automated password guessing, high server resource consumption (DoS on hashing algorithms like bcrypt/Argon2), "
                "and credential stuffing attacks."
            ),
            recommended_action=(
                "Deploy a multi-tier rate limiter at the API gateway or reverse proxy (Nginx/Traefik or Redis Leaky Bucket):\n"
                "1. Tier 1 (IP-based): Maximum 10 requests per minute per IP.\n"
                "2. Tier 2 (Account-based): Maximum 5 attempts per 15 minutes per username.\n"
                "3. Return HTTP 429 'Too Many Requests' with 'Retry-After: 900' header and informative error payload."
            ),
            implementation_priority="CRITICAL" if bf_clusters else "HIGH",
            technical_specification=(
                "Redis Token Bucket configuration: Key `ratelimit:auth:ip:{ip}` with capacity 10, refill rate 1 token / 6s. "
                "Secondary Key `ratelimit:auth:user:{username}` with capacity 5, refill rate 1 token / 180s."
            ),
            verification_method=(
                "Execute local test script emitting 7 consecutive failed login attempts within 10 seconds. "
                "Verify attempt 6 returns status code 429 with 'Retry-After: 900' header and payload `{ 'error': 'Rate limit exceeded' }`."
            )
        )
    )

    # 2. Temporary Account Lockout
    recs.append(
        SecurityRecommendation(
            id="REC-02-LOCKOUT",
            category="ACCOUNT_LOCKOUT",
            title="Deploy Progressive Account Lockout with Exponential Backoff",
            observed_evidence=(
                f"Identified multiple accounts experiencing repeated failed authentications (e.g. up to {max([c.failure_count for c in clusters], default=5)} failures on single accounts). "
                "Accounts remain unlocked, allowing continuous sequential login attempts."
            ),
            inferred_risk=(
                "Lack of temporary lockout allows attackers to conduct exhaustive dictionary attacks indefinitely without human intervention."
            ),
            recommended_action=(
                "Enforce progressive account lockout:\n"
                "- 5 failed attempts within 15 minutes triggers a 15-minute temporary freeze.\n"
                "- Second violation within 24 hours increases lockout duration to 60 minutes.\n"
                "- Dispatch automated security alert email to the student's registered secondary contact with a one-click unlock token."
            ),
            implementation_priority="HIGH",
            technical_specification=(
                "Database/Cache schema: `account_lockouts(user_id, failed_count, locked_until, unlock_token, notify_sent_at)`. "
                "Ensure generic login response ('Invalid username or password') to avoid username enumeration while internally enforcing the block."
            ),
            verification_method=(
                "Simulate 5 consecutive bad password entries against a dedicated test account on localhost. "
                "Verify 6th attempt is rejected immediately without database hash comparison, and a simulated alert dispatch is logged."
            )
        )
    )

    # 3. Multi-Factor Authentication
    spray_clusters = [c for c in clusters if c.cluster_type == "PASSWORD_SPRAY"]
    recs.append(
        SecurityRecommendation(
            id="REC-03-MFA",
            category="MFA",
            title="Enforce Phishing-Resistant Multi-Factor Authentication (MFA / WebAuthn)",
            observed_evidence=(
                f"Dataset shows {baseline.unique_targeted_users} unique accounts targeted across {baseline.unique_source_ips} IPs. "
                + (f"Horizontal password spraying detected across {len(spray_clusters[0].target_users)} accounts." if spray_clusters else "Single-factor password barrier provides zero defense once credentials are breached.")
            ),
            inferred_risk=(
                "Password-only authentication leaves the entire student body vulnerable to password spraying, phishing, and breach dump replays. "
                "A compromised password translates directly into full portal account takeover."
            ),
            recommended_action=(
                "Mandate step-up MFA for all student and faculty portal logins:\n"
                "1. Support FIDO2 / WebAuthn Passkeys as primary second factor.\n"
                "2. Support TOTP (Google Authenticator, Microsoft Authenticator) as backup.\n"
                "3. Deprecate SMS/email OTP due to SIM swapping and interception risks."
            ),
            implementation_priority="CRITICAL",
            technical_specification=(
                "Implement RFC 6238 TOTP with 30s time-step and WebAuthn W3C Recommendation. "
                "Store user TOTP secrets encrypted at rest using AES-256-GCM."
            ),
            verification_method=(
                "Authenticate test account with correct username and password. "
                "Verify session token is NOT issued until valid 6-digit TOTP code or WebAuthn assertion is validated."
            )
        )
    )

    # 4. Improved Authentication Logging & Telemetry
    recs.append(
        SecurityRecommendation(
            id="REC-04-LOGGING",
            category="LOGGING_ENRICHMENT",
            title="Modernize Authentication Logging to Structured JSON with Contextual Telemetry",
            observed_evidence=(
                f"Analyzed log format contains standard CSV fields (timestamp, source_ip, username, status). "
                "Lacks request UUID, session correlation IDs, TLS version, JA3 fingerprints, and detailed client geo-context."
            ),
            inferred_risk=(
                "Insufficient log context increases incident investigation time, impedes automated SIEM correlation, "
                "and creates forensic gaps during post-breach investigation."
            ),
            recommended_action=(
                "Upgrade logging pipeline to structured JSON format following Elastic Common Schema (ECS):\n"
                "- Add `event.id` (UUIDv4) and `trace.id`.\n"
                "- Record `client.geo`, `network.transport`, `tls.cipher`, `http.request.id`.\n"
                "- Include `user.target.id` and sanitized failure category (e.g., `PASSWORD_MISMATCH`, `USER_NOT_FOUND`)."
            ),
            implementation_priority="MEDIUM",
            technical_specification=(
                "Configure Python logging or reverse proxy access log to emit ECS JSON:\n"
                "{\"@timestamp\":\"2026-11-20T12:00:00Z\",\"event.category\":\"authentication\",\"event.action\":\"login_failed\",\"source.ip\":\"198.51.100.22\",\"user.name\":\"student42\",\"event.outcome\":\"failure\"}"
            ),
            verification_method=(
                "Trigger a test authentication event and inspect SIEM output; "
                "confirm all required ECS fields are populated and valid JSON is produced."
            )
        )
    )

    # 5. SIEM Alerting for Unusual Patterns & Off-Hours Anomalies
    recs.append(
        SecurityRecommendation(
            id="REC-05-ALERTING",
            category="SIEM_ALERTING",
            title="Configure Automated SIEM Detection Rules for Authentication Anomalies",
            observed_evidence=(
                f"Identified {len(clusters)} distinct attack/burst clusters in analyzed dataset. "
                f"Observed {baseline.off_hours_attempts} off-hours authentication attempts outside normal student portal operational windows."
            ),
            inferred_risk=(
                "Delayed detection of active brute force or spraying campaigns allows adversaries to operate undetected for hours or days."
            ),
            recommended_action=(
                "Implement real-time Sigma / SIEM correlation rules:\n"
                "1. Rule AUTH-01: > 5 failures from single IP within 5 minutes -> Priority HIGH alert.\n"
                "2. Rule AUTH-02: Single IP targeting > 3 distinct usernames in 15 minutes -> Priority HIGH alert.\n"
                "3. Rule AUTH-03: Sudden 300% spike in authentication failures during nocturnal hours (23:00 - 06:00) -> Priority MEDIUM alert."
            ),
            implementation_priority="HIGH",
            technical_specification=(
                "Sigma rule specification with Prometheus/Elasticsearch alert triggers emitting Webhook notifications to SOC Slack/Teams channel."
            ),
            verification_method=(
                "Replay sample synthetic brute force log stream through SIEM rule engine; "
                "confirm alerting webhook triggers within < 10 seconds of threshold breach."
            )
        )
    )

    return recs
