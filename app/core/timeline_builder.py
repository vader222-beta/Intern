from collections import defaultdict
from datetime import datetime
from typing import List, Dict, Any, Optional

from app.models.schemas import RawAuthRecord, IncidentTimelineItem, AttackCluster, MistakeClassification

def parse_iso(ts_str: str) -> datetime:
    try:
        return datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
    except Exception:
        return datetime.fromisoformat(ts_str)

def build_incident_timeline(
    records: List[RawAuthRecord],
    clusters: List[AttackCluster],
    mistakes: List[MistakeClassification]
) -> List[IncidentTimelineItem]:
    if not records:
        return []

    # Map mistake classifications for quick lookup: (username, ip) -> classification
    mistake_map = {(m.username, m.source_ip): m for m in mistakes}

    # Map cluster membership for records
    ip_to_clusters = defaultdict(list)
    for c in clusters:
        ip_to_clusters[c.source_ip].append(c)

    sorted_records = sorted(records, key=lambda r: parse_iso(r.timestamp))
    timeline_items: List[IncidentTimelineItem] = []

    # Count consecutive attempts per (user, ip)
    attempt_tracker = defaultdict(int)

    for idx, r in enumerate(sorted_records):
        attempt_tracker[(r.username, r.source_ip)] += 1
        curr_attempt_count = attempt_tracker[(r.username, r.source_ip)]

        m_eval = mistake_map.get((r.username, r.source_ip))
        matched_cluster = None
        for c in ip_to_clusters.get(r.source_ip, []):
            if c.start_time <= r.timestamp <= c.end_time:
                matched_cluster = c
                break

        # Event type determination
        event_type = "BENIGN_AUTH"
        severity = "INFO"
        notes = "Standard authentication attempt within nominal baseline."

        if r.status == "SUCCESS":
            if curr_attempt_count > 4 or (matched_cluster and matched_cluster.severity in ("HIGH", "CRITICAL")):
                event_type = "SUCCESS_AFTER_BURST"
                severity = "CRITICAL"
                notes = f"SUSPICIOUS: Successful authentication immediately following {curr_attempt_count - 1} prior failed attempts! Possible credential compromise."
            elif curr_attempt_count > 1:
                event_type = "RESOLVED_USER_RECOVERY"
                severity = "LOW"
                notes = f"Legitimate authentication success after {curr_attempt_count - 1} earlier attempt(s). Normal user recovery."
            else:
                event_type = "NOMINAL_LOGIN"
                severity = "INFO"
                notes = "Successful single-attempt student portal login."

        elif r.status in ("FAILURE", "LOCKED"):
            if matched_cluster:
                if matched_cluster.cluster_type == "PASSWORD_SPRAY":
                    event_type = "PASSWORD_SPRAY_PROBE"
                    severity = matched_cluster.severity
                    notes = f"Correlated with {matched_cluster.id}: Password spray probing across {len(matched_cluster.target_users)} student accounts."
                elif matched_cluster.cluster_type == "TARGETED_BRUTE_FORCE":
                    event_type = "BRUTE_FORCE_ATTEMPT"
                    severity = matched_cluster.severity
                    notes = f"Correlated with {matched_cluster.id}: High-rate vertical dictionary attempt #{curr_attempt_count} on user '{r.username}'."
                elif matched_cluster.cluster_type == "CREDENTIAL_STUFFING":
                    event_type = "CREDENTIAL_STUFFING_PROBE"
                    severity = "HIGH"
                    notes = f"Correlated with {matched_cluster.id}: Distributed credential stuffing attempt from origin {r.source_ip}."
                elif matched_cluster.cluster_type == "OFF_HOURS_ANOMALY":
                    event_type = "OFF_HOURS_FAILURE"
                    severity = "MEDIUM"
                    notes = "Authentication failure outside operational campus portal hours (23:00 - 06:00)."
                else:
                    event_type = "ANOMALOUS_FAILURE"
                    severity = "MEDIUM"
                    notes = f"Repeated authentication failure (attempt #{curr_attempt_count})."

            elif m_eval and m_eval.classification == "LIKELY_USER_MISTAKE":
                event_type = "LIKELY_USER_ERROR"
                severity = "LOW"
                notes = f"Minor authentication anomaly: attempt #{curr_attempt_count}. Consistent with typographical input error."

            else:
                if curr_attempt_count >= 3:
                    event_type = "REPEATED_FAILURE"
                    severity = "MEDIUM"
                    notes = f"Multiple consecutive failed attempts (attempt #{curr_attempt_count}) without successful resolution."
                else:
                    event_type = "FAILED_LOGIN"
                    severity = "LOW"
                    notes = f"Initial failed login for user '{r.username}'."

        correlation_id = matched_cluster.id if matched_cluster else (f"MISTAKE-{r.username}" if m_eval and m_eval.classification == "LIKELY_USER_MISTAKE" else None)

        timeline_items.append(
            IncidentTimelineItem(
                id=f"EVT-{idx+1:05d}",
                timestamp=r.timestamp,
                source_ip=r.source_ip,
                username=r.username,
                event_type=event_type,
                auth_result=r.status,
                repeated_attempts=curr_attempt_count,
                severity=severity,
                investigation_notes=notes,
                correlation_id=correlation_id
            )
        )

    return timeline_items
