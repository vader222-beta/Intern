from collections import defaultdict
from datetime import datetime
from typing import List, Dict, Any, Tuple

from app.models.schemas import (
    RawAuthRecord, LogValidationResult, BaselineMetrics, AttackCluster,
    MistakeClassification, IncidentTimelineItem, ThreatModelItem,
    SecurityRecommendation, TimeSeriesPoint, AnalysisResponse
)
from app.core.parser import parse_and_validate_csv, parse_flexible_timestamp
from app.core.clustering import detect_attack_clusters
from app.core.mistake_classifier import classify_mistakes_vs_attacks
from app.core.timeline_builder import build_incident_timeline
from app.core.threat_model import generate_threat_models
from app.core.recommendations import generate_security_recommendations

def calculate_baseline(records: List[RawAuthRecord], clusters: List[AttackCluster]) -> BaselineMetrics:
    if not records:
        return BaselineMetrics()

    total = len(records)
    successes = sum(1 for r in records if r.status == "SUCCESS")
    failures = sum(1 for r in records if r.status in ("FAILURE", "LOCKED"))
    fail_rate = (failures / total * 100.0) if total > 0 else 0.0

    unique_ips = len(set(r.source_ip for r in records))
    unique_users = len(set(r.username for r in records))

    # Time distribution
    hour_counts = defaultdict(int)
    normal_hours = 0
    off_hours = 0

    for r in records:
        dt = parse_flexible_timestamp(r.timestamp)
        if dt:
            hour_counts[dt.hour] += 1
            if 7 <= dt.hour < 23:
                normal_hours += 1
            else:
                off_hours += 1

    peak_hour = max(hour_counts.keys(), key=lambda h: hour_counts[h]) if hour_counts else 12
    avg_per_hour = round(total / max(len(hour_counts), 1), 1)

    # Calculate user baseline failure rate (excluding high-volume attack clusters)
    attack_ips = set(c.source_ip for c in clusters if c.severity in ("HIGH", "CRITICAL"))
    benign_records = [r for r in records if r.source_ip not in attack_ips]
    benign_fails = sum(1 for r in benign_records if r.status in ("FAILURE", "LOCKED"))
    user_baseline = (benign_fails / len(benign_records) * 100.0) if benign_records else 5.0

    suspicious_count = sum(c.attempt_count for c in clusters)

    return BaselineMetrics(
        total_attempts=total,
        successful_attempts=successes,
        failed_attempts=failures,
        failure_rate_percent=round(fail_rate, 2),
        unique_source_ips=unique_ips,
        unique_targeted_users=unique_users,
        normal_hours_attempts=normal_hours,
        off_hours_attempts=off_hours,
        peak_activity_hour=peak_hour,
        average_attempts_per_hour=avg_per_hour,
        normal_user_baseline_failure_rate=round(user_baseline, 2),
        suspicious_indicator_count=suspicious_count
    )

def build_time_series(records: List[RawAuthRecord], clusters: List[AttackCluster]) -> List[TimeSeriesPoint]:
    if not records:
        return []

    # Map cluster windows for suspicious tag
    bucket_map = defaultdict(lambda: {"total": 0, "success": 0, "failure": 0, "suspicious": 0})

    for r in records:
        dt = parse_flexible_timestamp(r.timestamp)
        if not dt:
            continue
        # Bucket by YYYY-MM-DD HH:00
        bucket_key = dt.strftime("%Y-%m-%d %H:00")
        bucket_map[bucket_key]["total"] += 1
        if r.status == "SUCCESS":
            bucket_map[bucket_key]["success"] += 1
        else:
            bucket_map[bucket_key]["failure"] += 1

        # Check if falls within an attack cluster
        is_suspicious = False
        for c in clusters:
            if c.start_time <= r.timestamp <= c.end_time and (c.source_ip == r.source_ip or r.username in c.target_users):
                is_suspicious = True
                break
        if is_suspicious:
            bucket_map[bucket_key]["suspicious"] += 1

    sorted_keys = sorted(bucket_map.keys())
    return [
        TimeSeriesPoint(
            time_bucket=k,
            total=bucket_map[k]["total"],
            success=bucket_map[k]["success"],
            failure=bucket_map[k]["failure"],
            suspicious=bucket_map[k]["suspicious"]
        )
        for k in sorted_keys
    ]

def analyze_authentication_dataset(csv_content: str, filename: str = "dataset.csv") -> AnalysisResponse:
    records, validation = parse_and_validate_csv(csv_content, filename)

    if not records:
        # Return empty shell with validation errors
        return AnalysisResponse(
            dataset_name=filename,
            validation=validation,
            baseline=BaselineMetrics(),
            attack_clusters=[],
            mistake_evaluations=[],
            timeline=[],
            threat_models=[],
            recommendations=[],
            time_series=[],
            top_source_ips=[],
            top_targeted_users=[],
            severity_breakdown={"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        )

    # 1. Cluster detection
    clusters = detect_attack_clusters(records)

    # 2. Mistake vs attack classification
    mistakes = classify_mistakes_vs_attacks(records)

    # 3. Baseline metrics
    baseline = calculate_baseline(records, clusters)

    # 4. Incident timeline
    timeline = build_incident_timeline(records, clusters, mistakes)

    # 5. Threat models
    threat_models = generate_threat_models(baseline, clusters)

    # 6. Recommendations
    recommendations = generate_security_recommendations(baseline, clusters)

    # 7. Time series points
    time_series = build_time_series(records, clusters)

    # 8. Top source IPs
    ip_stats = defaultdict(lambda: {"total": 0, "failures": 0, "successes": 0, "targets": set()})
    for r in records:
        ip_stats[r.source_ip]["total"] += 1
        if r.status == "SUCCESS":
            ip_stats[r.source_ip]["successes"] += 1
        else:
            ip_stats[r.source_ip]["failures"] += 1
        ip_stats[r.source_ip]["targets"].add(r.username)

    top_ips = sorted(
        [
            {
                "ip": ip,
                "total": data["total"],
                "failures": data["failures"],
                "successes": data["successes"],
                "unique_targets": len(data["targets"]),
                "failure_rate": round(data["failures"] / data["total"] * 100, 1),
                "is_anomalous": data["failures"] >= 5 or len(data["targets"]) >= 4
            }
            for ip, data in ip_stats.items()
        ],
        key=lambda x: x["failures"],
        reverse=True
    )[:10]

    # 9. Top targeted accounts
    user_stats = defaultdict(lambda: {"total": 0, "failures": 0, "successes": 0, "ips": set()})
    for r in records:
        user_stats[r.username]["total"] += 1
        if r.status == "SUCCESS":
            user_stats[r.username]["successes"] += 1
        else:
            user_stats[r.username]["failures"] += 1
        user_stats[r.username]["ips"].add(r.source_ip)

    top_users = sorted(
        [
            {
                "username": u,
                "total": data["total"],
                "failures": data["failures"],
                "successes": data["successes"],
                "unique_ips": len(data["ips"]),
                "failure_rate": round(data["failures"] / data["total"] * 100, 1),
                "is_targeted": data["failures"] >= 5
            }
            for u, data in user_stats.items()
        ],
        key=lambda x: x["failures"],
        reverse=True
    )[:10]

    # 10. Severity breakdown
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for item in timeline:
        sev = item.severity.upper()
        if sev in severity_counts:
            severity_counts[sev] += 1
        else:
            severity_counts["INFO"] += 1

    return AnalysisResponse(
        dataset_name=filename,
        validation=validation,
        baseline=baseline,
        attack_clusters=clusters,
        mistake_evaluations=mistakes,
        timeline=timeline,
        threat_models=threat_models,
        recommendations=recommendations,
        time_series=time_series,
        top_source_ips=top_ips,
        top_targeted_users=top_users,
        severity_breakdown=severity_counts
    )
