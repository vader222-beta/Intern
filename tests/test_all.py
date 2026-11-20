import unittest
from datetime import datetime

from app.core.parser import parse_and_validate_csv, is_valid_ip, parse_flexible_timestamp
from app.core.analyzer import analyze_authentication_dataset, calculate_baseline
from app.core.mistake_classifier import classify_mistakes_vs_attacks
from app.core.clustering import detect_attack_clusters
from app.core.threat_model import generate_threat_models
from app.core.recommendations import generate_security_recommendations
from app.core.report_generator import generate_incident_report, format_report_markdown
from app.models.schemas import RawAuthRecord, BaselineMetrics, AttackCluster

class TestCSVParser(unittest.TestCase):
    def test_valid_csv_parsing(self):
        csv_text = """timestamp,source_ip,username,status,user_agent,failure_reason
2026-11-20 10:00:00,192.0.2.10,alex.turner,SUCCESS,Mozilla/5.0,
2026-11-20 10:01:00,192.0.2.11,emily.watson,FAILURE,Mozilla/5.0,Bad password
"""
        records, validation = parse_and_validate_csv(csv_text, "test.csv")
        self.assertEqual(len(records), 2)
        self.assertEqual(validation.valid_rows, 2)
        self.assertEqual(validation.malformed_rows, 0)
        self.assertEqual(validation.duplicate_rows, 0)
        self.assertEqual(records[0].status, "SUCCESS")
        self.assertEqual(records[1].status, "FAILURE")

    def test_empty_csv(self):
        records, validation = parse_and_validate_csv("", "empty.csv")
        self.assertEqual(len(records), 0)
        self.assertGreater(len(validation.validation_errors), 0)
        self.assertEqual(validation.validation_errors[0].error_type, "EMPTY_FILE")

    def test_missing_essential_columns(self):
        csv_text = "random_col_1,random_col_2\nval1,val2\n"
        records, validation = parse_and_validate_csv(csv_text, "missing_cols.csv")
        self.assertEqual(len(records), 0)
        self.assertTrue(any(err.error_type == "MISSING_COLUMNS" for err in validation.validation_errors))

    def test_malformed_rows_and_duplicates(self):
        csv_text = """timestamp,source_ip,username,status
2026-11-20 10:00:00,192.0.2.10,alex.turner,SUCCESS
2026-11-20 10:00:00,192.0.2.10,alex.turner,SUCCESS
INVALID_DATE,192.0.2.10,alex.turner,SUCCESS
2026-11-20 10:01:00,NOT_AN_IP,alex.turner,SUCCESS
2026-11-20 10:02:00,192.0.2.10,,SUCCESS
2026-11-20 10:03:00,192.0.2.10,alex.turner,WEIRD_STATUS
"""
        records, validation = parse_and_validate_csv(csv_text, "edge.csv")
        self.assertEqual(len(records), 1)  # only first valid row
        self.assertEqual(validation.duplicate_rows, 1)
        self.assertEqual(validation.malformed_rows, 4)

    def test_ip_validation(self):
        self.assertTrue(is_valid_ip("192.0.2.1"))
        self.assertTrue(is_valid_ip("127.0.0.1"))
        self.assertTrue(is_valid_ip("localhost"))
        self.assertTrue(is_valid_ip("2001:db8::1"))
        self.assertFalse(is_valid_ip("999.999.999.999"))
        self.assertFalse(is_valid_ip("not_an_ip"))
        self.assertFalse(is_valid_ip(""))

class TestAnalyzerAndClustering(unittest.TestCase):
    def test_targeted_brute_force_detection(self):
        csv_rows = ["timestamp,source_ip,username,status"]
        for s in range(12):
            csv_rows.append(f"2026-11-20 12:00:{s:02d},198.51.100.45,admin_portal,FAILURE")
        csv_content = "\n".join(csv_rows)

        res = analyze_authentication_dataset(csv_content, "brute.csv")
        self.assertEqual(res.baseline.failed_attempts, 12)
        self.assertGreaterEqual(len(res.attack_clusters), 1)
        self.assertTrue(any(c.cluster_type == "TARGETED_BRUTE_FORCE" for c in res.attack_clusters))
        self.assertTrue(any(c.severity in ("HIGH", "CRITICAL") for c in res.attack_clusters))

    def test_password_spray_detection(self):
        csv_rows = ["timestamp,source_ip,username,status"]
        for i in range(8):
            csv_rows.append(f"2026-11-20 13:00:{i*5:02d},203.0.113.88,student_{i},FAILURE")
        csv_content = "\n".join(csv_rows)

        res = analyze_authentication_dataset(csv_content, "spray.csv")
        self.assertGreaterEqual(len(res.attack_clusters), 1)
        spray_clusters = [c for c in res.attack_clusters if c.cluster_type == "PASSWORD_SPRAY"]
        self.assertEqual(len(spray_clusters), 1)
        self.assertEqual(len(spray_clusters[0].target_users), 8)

    def test_user_mistake_differentiation(self):
        records = [
            RawAuthRecord(timestamp="2026-11-20 10:00:00", source_ip="192.0.2.20", username="emily.watson", status="FAILURE"),
            RawAuthRecord(timestamp="2026-11-20 10:00:10", source_ip="192.0.2.20", username="emily.watson", status="FAILURE"),
            RawAuthRecord(timestamp="2026-11-20 10:00:25", source_ip="192.0.2.20", username="emily.watson", status="SUCCESS"),
        ]
        evals = classify_mistakes_vs_attacks(records)
        self.assertEqual(len(evals), 1)
        self.assertEqual(evals[0].classification, "LIKELY_USER_MISTAKE")
        self.assertTrue(evals[0].resolved_by_success)

    def test_sustained_attack_differentiation(self):
        records = [
            RawAuthRecord(timestamp=f"2026-11-20 11:00:{i*3:02d}", source_ip="198.51.100.99", username="attacker_target", status="FAILURE")
            for i in range(6)
        ]
        evals = classify_mistakes_vs_attacks(records)
        self.assertEqual(len(evals), 1)
        self.assertEqual(evals[0].classification, "SUSPICIOUS_ATTACK")

class TestThreatModelAndReporting(unittest.TestCase):
    def test_threat_models_structure(self):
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
        self.assertGreaterEqual(len(tms), 4)
        for tm in tms:
            self.assertTrue(bool(tm.asset_and_owner))
            self.assertTrue(bool(tm.trust_boundary_and_entry_point))
            self.assertTrue(bool(tm.threat_scenario_and_precondition))
            self.assertTrue(bool(tm.existing_control_and_evidence))
            self.assertTrue(bool(tm.risk_rating_with_rationale))
            self.assertTrue(bool(tm.recommended_mitigation_and_verification_step))

    def test_recommendations_evidence_vs_risk_distinction(self):
        baseline = BaselineMetrics(total_attempts=100, failed_attempts=20, failure_rate_percent=20.0)
        clusters = []
        recs = generate_security_recommendations(baseline, clusters)
        self.assertGreaterEqual(len(recs), 5)
        for r in recs:
            self.assertTrue(bool(r.observed_evidence))
            self.assertTrue(bool(r.inferred_risk))
            self.assertTrue(bool(r.recommended_action))
            self.assertTrue(bool(r.verification_step))

    def test_incident_report_generation(self):
        baseline = BaselineMetrics(total_attempts=100, failed_attempts=20, failure_rate_percent=20.0)
        clusters = []
        recs = generate_security_recommendations(baseline, clusters)
        tms = generate_threat_models(baseline, clusters)
        report = generate_incident_report(baseline, clusters, recs, tms)
        self.assertTrue(report.report_id.startswith("IR-SOC-"))
        self.assertIn("FORMAL COMPLIANCE & AUTHORIZATION ATTESTATION", report.authorization_statement)
        md = format_report_markdown(report)
        self.assertIn("Compliance and Authorization Statement", md)
        self.assertIn("Executive Summary", md)

if __name__ == "__main__":
    unittest.main()
