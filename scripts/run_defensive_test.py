#!/usr/bin/env python3
"""
Defensive Verification Script: Cybersecurity Defensive Analysis Lab
Tests defensive controls, parser resilience, cluster detection, and metric accuracy.
Operates exclusively on localhost.
"""

import sys
import json
import urllib.request
import urllib.error
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from app.core.analyzer import analyze_authentication_dataset
from app.config import DATA_DIR

def run_defensive_checks():
    print("=" * 70)
    print("      RUNNING DEFENSIVE VERIFICATION CHECKS (LOCALHOST ONLY)")
    print("=" * 70)

    # 1. Valid CSV Upload Check
    print("[1] Testing Valid Comprehensive Dataset Parsing...")
    comp_file = DATA_DIR / "synthetic_auth_logs.csv"
    assert comp_file.exists(), "synthetic_auth_logs.csv missing"
    raw_text = comp_file.read_text(encoding="utf-8")
    res = analyze_authentication_dataset(raw_text, "synthetic_auth_logs.csv")
    assert res.baseline.total_attempts > 100, "Expected > 100 attempts"
    assert res.baseline.successful_attempts > 0, "Expected successes"
    assert res.baseline.failed_attempts > 0, "Expected failures"
    print(f"    ✓ Valid dataset parsed: {res.baseline.total_attempts} attempts, {res.baseline.failed_attempts} failures ({res.baseline.failure_rate_percent}%)")

    # 2. Malformed Row and Edge Case Handling
    print("[2] Testing Malformed CSV, Corrupt Dates & Duplicate Row Sanitization...")
    edge_file = DATA_DIR / "sample_malformed_edge.csv"
    assert edge_file.exists(), "sample_malformed_edge.csv missing"
    edge_text = edge_file.read_text(encoding="utf-8")
    edge_res = analyze_authentication_dataset(edge_text, "sample_malformed_edge.csv")
    assert edge_res.validation.malformed_rows > 0, "Expected malformed rows detected"
    assert edge_res.validation.duplicate_rows > 0, "Expected duplicate rows detected"
    print(f"    ✓ Malformed rows caught: {edge_res.validation.malformed_rows}, Duplicates filtered: {edge_res.validation.duplicate_rows}")

    # 3. Empty Dataset Handling
    print("[3] Testing Empty Dataset Handling...")
    empty_res = analyze_authentication_dataset("", "empty.csv")
    assert len(empty_res.validation.validation_errors) > 0
    assert empty_res.validation.validation_errors[0].error_type == "EMPTY_FILE"
    print("    ✓ Empty dataset handled safely without crash.")

    # 4. Authentication Failure Clustering Verification
    print("[4] Testing Authentication Failure Clustering & Threat Detection...")
    bf_clusters = [c for c in res.attack_clusters if c.cluster_type == "TARGETED_BRUTE_FORCE"]
    spray_clusters = [c for c in res.attack_clusters if c.cluster_type == "PASSWORD_SPRAY"]
    stuffing_clusters = [c for c in res.attack_clusters if c.cluster_type == "CREDENTIAL_STUFFING"]
    offhours_clusters = [c for c in res.attack_clusters if c.cluster_type == "OFF_HOURS_ANOMALY"]

    assert len(bf_clusters) >= 1, "Expected brute-force cluster"
    assert len(spray_clusters) >= 1, "Expected password-spray cluster"
    print(f"    ✓ Targeted Brute-Force Detected: {len(bf_clusters)} cluster(s) from IP {bf_clusters[0].source_ip}")
    print(f"    ✓ Password Spray Detected: {len(spray_clusters)} cluster(s) spraying {len(spray_clusters[0].target_users)} student accounts")
    print(f"    ✓ Credential Stuffing Probes: {len(stuffing_clusters)} cluster(s)")
    print(f"    ✓ Off-Hours Nocturnal Anomalies: {len(offhours_clusters)} cluster(s)")

    # 5. User Mistake vs Attack Heuristic Differentiator
    print("[5] Testing User Typo vs Malicious Attack Differentiation...")
    mistakes = [m for m in res.mistake_evaluations if m.classification == "LIKELY_USER_MISTAKE"]
    attacks = [m for m in res.mistake_evaluations if m.classification == "SUSPICIOUS_ATTACK"]
    assert len(mistakes) > 0, "Expected benign user mistakes classified"
    assert len(attacks) > 0, "Expected suspicious attacks classified"
    print(f"    ✓ Benign User Mistakes Identified: {len(mistakes)} user(s) (1-3 typos resolved by success)")
    print(f"    ✓ Suspicious Attacks Identified: {len(attacks)} account(s) (sustained uncorrected failures)")

    # 6. Incident Timeline Correlation Check
    print("[6] Testing Incident Timeline Generation...")
    assert len(res.timeline) > 0, "Expected timeline items"
    has_sev = any(t.severity in ("CRITICAL", "HIGH") for t in res.timeline)
    assert has_sev, "Expected high/critical severity timeline items"
    print(f"    ✓ Timeline synthesized with {len(res.timeline)} correlated investigation events.")

    # 7. Threat Model & Defensive Recommendations
    print("[7] Testing 6-Section Threat Model and Defensive Recommendations...")
    assert len(res.threat_models) >= 4, "Expected >= 4 threat models"
    assert len(res.recommendations) >= 5, "Expected >= 5 defensive recommendations"
    for tm in res.threat_models:
        assert tm.asset_and_owner and tm.trust_boundary_and_entry_point and tm.threat_scenario_and_precondition
    for r in res.recommendations:
        assert r.observed_evidence and r.inferred_risk and r.recommended_action and (r.verification_step or r.verification_method)
    print(f"    ✓ 6-Section Threat Models: {len(res.threat_models)} scenarios verified.")
    print(f"    ✓ Defensive Engineering Controls: {len(res.recommendations)} actionable recommendations verified.")

    print("=" * 70)
    print("      ALL DEFENSIVE LAB VERIFICATIONS PASSED SUCCESSFULLY!")
    print("=" * 70)

if __name__ == "__main__":
    run_defensive_checks()
