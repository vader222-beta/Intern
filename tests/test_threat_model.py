import pytest
from app.core.threat_model import generate_threat_models
from app.core.recommendations import generate_security_recommendations
from app.models.schemas import BaselineMetrics, AttackCluster

def test_threat_models_structure():
    baseline = BaselineMetrics(
        total_attempts=500,
        successful_attempts=400,
        failed_attempts=100,
        failure_rate_percent=20.0,
        unique_source_ips=30,
        unique_targeted_users=25
    )
    clusters = [
        AttackCluster(
            id="INC-001",
            cluster_type="TARGETED_BRUTE_FORCE",
            source_ip="198.51.100.45",
            target_users=["admin_portal"],
            attempt_count=25,
            failure_count=25,
            success_count=0,
            start_time="2026-11-20 12:00:00",
            end_time="2026-11-20 12:02:00",
            duration_seconds=120.0,
            velocity_attempts_per_minute=12.5,
            severity="HIGH",
            confidence="HIGH",
            indicators=["Rapid failure rate"],
            description="Brute force test"
        )
    ]
    tms = generate_threat_models(baseline, clusters)
    assert len(tms) >= 4
    for tm in tms:
        # Verify 6 essential threat-modelling sections from user requirements
        assert tm.asset_and_owner
        assert tm.trust_boundary_and_entry_point
        assert tm.threat_scenario_and_precondition
        assert tm.existing_control_and_evidence
        assert tm.risk_rating_with_rationale
        assert tm.recommended_mitigation_and_verification_step

def test_recommendations_evidence_vs_risk_distinction():
    baseline = BaselineMetrics(total_attempts=100, failed_attempts=20, failure_rate_percent=20.0)
    clusters = []
    recs = generate_security_recommendations(baseline, clusters)
    assert len(recs) >= 5
    for r in recs:
        # Verify clear separation of observed evidence from inferred risk
        assert r.observed_evidence
        assert r.inferred_risk
        assert r.recommended_action
        assert r.verification_method
