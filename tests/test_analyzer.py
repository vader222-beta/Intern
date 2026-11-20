import pytest
from app.core.analyzer import analyze_authentication_dataset
from app.core.mistake_classifier import classify_mistakes_vs_attacks
from app.models.schemas import RawAuthRecord

def test_targeted_brute_force_detection():
    # 10 failed logins on admin_portal from 198.51.100.45 in 1 minute
    csv_rows = ["timestamp,source_ip,username,status"]
    for s in range(10):
        csv_rows.append(f"2026-11-20 12:00:{s:02d},198.51.100.45,admin_portal,FAILURE")
    csv_content = "\n".join(csv_rows)

    res = analyze_authentication_dataset(csv_content, "brute.csv")
    assert res.baseline.failed_attempts == 10
    assert len(res.attack_clusters) >= 1
    assert any(c.cluster_type == "TARGETED_BRUTE_FORCE" for c in res.attack_clusters)
    assert any(c.severity in ("HIGH", "CRITICAL") for c in res.attack_clusters)

def test_password_spray_detection():
    # Single IP targeting 8 different usernames with failures
    csv_rows = ["timestamp,source_ip,username,status"]
    for i in range(8):
        csv_rows.append(f"2026-11-20 13:00:{i*5:02d},203.0.113.88,student_{i},FAILURE")
    csv_content = "\n".join(csv_rows)

    res = analyze_authentication_dataset(csv_content, "spray.csv")
    assert len(res.attack_clusters) >= 1
    spray_clusters = [c for c in res.attack_clusters if c.cluster_type == "PASSWORD_SPRAY"]
    assert len(spray_clusters) == 1
    assert len(spray_clusters[0].target_users) == 8

def test_user_mistake_differentiation():
    # 2 failures followed by success within 30 seconds
    records = [
        RawAuthRecord(timestamp="2026-11-20 10:00:00", source_ip="192.0.2.20", username="emily.watson", status="FAILURE"),
        RawAuthRecord(timestamp="2026-11-20 10:00:10", source_ip="192.0.2.20", username="emily.watson", status="FAILURE"),
        RawAuthRecord(timestamp="2026-11-20 10:00:25", source_ip="192.0.2.20", username="emily.watson", status="SUCCESS"),
    ]
    evals = classify_mistakes_vs_attacks(records)
    assert len(evals) == 1
    assert evals[0].classification == "LIKELY_USER_MISTAKE"
    assert evals[0].resolved_by_success is True

def test_sustained_attack_differentiation():
    # 6 failures without success
    records = [
        RawAuthRecord(timestamp=f"2026-11-20 11:00:{i*3:02d}", source_ip="198.51.100.99", username="attacker_target", status="FAILURE")
        for i in range(6)
    ]
    evals = classify_mistakes_vs_attacks(records)
    assert len(evals) == 1
    assert evals[0].classification == "SUSPICIOUS_ATTACK"
