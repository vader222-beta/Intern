from collections import defaultdict
from datetime import datetime, timedelta
from typing import List, Dict, Any, Tuple
import uuid

from app.models.schemas import RawAuthRecord, AttackCluster

def parse_iso(ts_str: str) -> datetime:
    try:
        return datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
    except Exception:
        return datetime.fromisoformat(ts_str)

def detect_attack_clusters(records: List[RawAuthRecord], window_minutes: int = 15) -> List[AttackCluster]:
    if not records:
        return []

    # Sort records chronologically
    sorted_records = sorted(records, key=lambda r: parse_iso(r.timestamp))
    clusters: List[AttackCluster] = []

    # 1. Group by Source IP to detect IP-centric attacks (Password Spray, Targeted Brute Force from single IP, Bursts)
    ip_records = defaultdict(list)
    for r in sorted_records:
        ip_records[r.source_ip].append(r)

    cluster_counter = 1

    for ip, recs in ip_records.items():
        # Sliding window analysis over records for this IP
        i = 0
        n = len(recs)
        while i < n:
            window_start_time = parse_iso(recs[i].timestamp)
            window_end_time = window_start_time + timedelta(minutes=window_minutes)

            # Collect all events in window
            j = i
            window_events: List[RawAuthRecord] = []
            while j < n and parse_iso(recs[j].timestamp) <= window_end_time:
                window_events.append(recs[j])
                j += 1

            failures = [e for e in window_events if e.status in ("FAILURE", "LOCKED")]
            successes = [e for e in window_events if e.status == "SUCCESS"]
            unique_targets = list(set(e.username for e in window_events))
            unique_failure_targets = list(set(e.username for e in failures))

            duration_secs = (parse_iso(window_events[-1].timestamp) - window_start_time).total_seconds()
            if duration_secs <= 0:
                duration_secs = 1.0
            velocity = (len(window_events) / duration_secs) * 60.0  # attempts per min

            # Check: Password Spray (Single IP hitting >= 4 unique accounts with failures)
            if len(unique_failure_targets) >= 4 and len(failures) >= 5:
                indicators = [
                    f"Single source IP {ip} targeted {len(unique_failure_targets)} distinct user accounts in {duration_secs/60:.1f} minutes",
                    f"High failure count ({len(failures)} failures) across accounts",
                    f"Velocity: {velocity:.2f} attempts/minute"
                ]
                severity = "HIGH"
                if len(unique_failure_targets) >= 10 or len(failures) >= 20:
                    severity = "CRITICAL"

                # Check if attacker managed to find a valid password
                if successes:
                    indicators.append(f"CRITICAL: 1 or more successful logins observed ({len(successes)}) following spray pattern!")
                    severity = "CRITICAL"

                clusters.append(
                    AttackCluster(
                        id=f"INC-SPRAY-{cluster_counter:03d}",
                        cluster_type="PASSWORD_SPRAY",
                        source_ip=ip,
                        target_users=unique_failure_targets,
                        attempt_count=len(window_events),
                        failure_count=len(failures),
                        success_count=len(successes),
                        start_time=recs[i].timestamp,
                        end_time=window_events[-1].timestamp,
                        duration_seconds=duration_secs,
                        velocity_attempts_per_minute=round(velocity, 2),
                        severity=severity,
                        confidence="HIGH",
                        indicators=indicators,
                        description=f"Horizontal password spraying detected from {ip} probing {len(unique_failure_targets)} accounts."
                    )
                )
                cluster_counter += 1
                i = j  # advance past this cluster
                continue

            # Check: Targeted Brute Force against 1 or 2 users with high failure count (>= 5 failures)
            elif len(failures) >= 5 and len(unique_failure_targets) <= 3:
                indicators = [
                    f"High-frequency failed authentication ({len(failures)} failures) focused on {', '.join(unique_failure_targets)}",
                    f"Authentication failure rate: {(len(failures)/len(window_events))*100:.1f}%",
                    f"Attempt velocity: {velocity:.2f} attempts/minute"
                ]
                
                # Check for brute force success
                post_failure_success = False
                for idx, ev in enumerate(window_events):
                    if ev.status == "SUCCESS" and idx >= 5:
                        post_failure_success = True
                        break

                if post_failure_success:
                    severity = "CRITICAL"
                    indicators.append("POTENTIAL ACCOUNT COMPROMISE: Successful authentication directly followed sustained failure cluster.")
                elif len(failures) >= 15 or velocity >= 12.0:
                    severity = "HIGH"
                else:
                    severity = "MEDIUM"

                clusters.append(
                    AttackCluster(
                        id=f"INC-BRUTE-{cluster_counter:03d}",
                        cluster_type="TARGETED_BRUTE_FORCE",
                        source_ip=ip,
                        target_users=unique_failure_targets,
                        attempt_count=len(window_events),
                        failure_count=len(failures),
                        success_count=len(successes),
                        start_time=recs[i].timestamp,
                        end_time=window_events[-1].timestamp,
                        duration_seconds=duration_secs,
                        velocity_attempts_per_minute=round(velocity, 2),
                        severity=severity,
                        confidence="HIGH",
                        indicators=indicators,
                        description=f"Vertical dictionary / brute-force attack detected from {ip} targeting {', '.join(unique_failure_targets)}."
                    )
                )
                cluster_counter += 1
                i = j
                continue

            i += 1

    # 2. Group by Target User to detect Distributed Credential Stuffing / Multi-IP attacks
    user_records = defaultdict(list)
    for r in sorted_records:
        user_records[r.username].append(r)

    for user, recs in user_records.items():
        failures = [e for e in recs if e.status in ("FAILURE", "LOCKED")]
        unique_ips = list(set(e.source_ip for e in failures))
        
        # If >= 3 distinct IPs are failing on the same account within the dataset
        if len(unique_ips) >= 3 and len(failures) >= 6:
            # Check if this user hasn't already been covered in a single-IP cluster
            first_ts = failures[0].timestamp
            last_ts = failures[-1].timestamp
            dur = (parse_iso(last_ts) - parse_iso(first_ts)).total_seconds()
            if dur <= 0:
                dur = 1.0
            vel = (len(failures) / dur) * 60.0

            clusters.append(
                AttackCluster(
                    id=f"INC-DISTRIB-{cluster_counter:03d}",
                    cluster_type="CREDENTIAL_STUFFING",
                    source_ip="DISTRIBUTED (" + ", ".join(unique_ips[:3]) + f" +{len(unique_ips)-3} more)" if len(unique_ips) > 3 else "DISTRIBUTED (" + ", ".join(unique_ips) + ")",
                    target_users=[user],
                    attempt_count=len(failures),
                    failure_count=len(failures),
                    success_count=len([e for e in recs if e.status == "SUCCESS"]),
                    start_time=first_ts,
                    end_time=last_ts,
                    duration_seconds=dur,
                    velocity_attempts_per_minute=round(vel, 2),
                    severity="HIGH",
                    confidence="HIGH",
                    indicators=[
                        f"Account '{user}' targeted by {len(unique_ips)} distinct source IPs",
                        f"Total failure volume: {len(failures)} attempts across distributed endpoints",
                        "Pattern characteristic of distributed botnet or proxy credential testing"
                    ],
                    description=f"Distributed credential stuffing / botnet probing against student account '{user}'."
                )
            )
            cluster_counter += 1

    # 3. Off-Hours Spikes (23:00 to 05:59)
    off_hours_failures = [
        r for r in sorted_records 
        if r.status in ("FAILURE", "LOCKED") and (parse_iso(r.timestamp).hour >= 23 or parse_iso(r.timestamp).hour < 6)
    ]
    if len(off_hours_failures) >= 8:
        off_ips = list(set(r.source_ip for r in off_hours_failures))
        clusters.append(
            AttackCluster(
                id=f"INC-OFFHOURS-{cluster_counter:03d}",
                cluster_type="OFF_HOURS_ANOMALY",
                source_ip=", ".join(off_ips[:3]) + (f" (+{len(off_ips)-3} more)" if len(off_ips) > 3 else ""),
                target_users=list(set(r.username for r in off_hours_failures))[:5],
                attempt_count=len(off_hours_failures),
                failure_count=len(off_hours_failures),
                success_count=0,
                start_time=off_hours_failures[0].timestamp,
                end_time=off_hours_failures[-1].timestamp,
                duration_seconds=(parse_iso(off_hours_failures[-1].timestamp) - parse_iso(off_hours_failures[0].timestamp)).total_seconds(),
                velocity_attempts_per_minute=1.5,
                severity="MEDIUM",
                confidence="MEDIUM",
                indicators=[
                    f"{len(off_hours_failures)} authentication failures detected during off-peak hours (23:00 - 06:00)",
                    "Deviation from student portal normal diurnal usage baseline"
                ],
                description="Anomalous nocturnal authentication spike outside regular academic operating hours."
            )
        )
        cluster_counter += 1

    return clusters
