"""
Unit tests for Task-3: Security Log Investigation
Validates:
- Normalization schema (timestamps, IPs, actions, results)
- Detection rules (Password Spray, Targeted Brute Force, Post-Spray Anomaly, Unknown Device)
- Strict separation of factual evidence vs analytical assumptions
- Containment controls and enhanced logging recommendations
- Report formatting and export generation
"""

import unittest
from pathlib import Path
from app.core.task3_investigation import (
    normalize_task3_log,
    classify_rfc_ip,
    get_task3_detection_rules,
    get_task3_recommendations,
    format_task3_markdown,
    format_task3_html,
    NormalizedEvent
)

class TestTask3Investigation(unittest.TestCase):

    def setUp(self):
        self.events = normalize_task3_log()
        self.rules = get_task3_detection_rules()
        self.recs = get_task3_recommendations()

    def test_log_ingestion_and_normalization_count(self):
        """Verify that exactly 12 events are ingested and normalized."""
        self.assertEqual(len(self.events), 12, "Task-3 log should contain exactly 12 normalized events")

    def test_timestamp_normalization(self):
        """Verify timestamps are normalized to UTC format."""
        for e in self.events:
            self.assertTrue(e.normalized_timestamp.endswith("UTC"))
            self.assertRegex(e.normalized_timestamp, r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC$")
            self.assertGreater(e.epoch_timestamp, 0)

    def test_rfc5737_ip_classification(self):
        """Verify RFC 5737 documentation IP ranges are properly classified."""
        self.assertIn("TEST-NET-1", classify_rfc_ip("192.0.2.18"))
        self.assertIn("TEST-NET-2", classify_rfc_ip("198.51.100.27"))
        self.assertIn("TEST-NET-3", classify_rfc_ip("203.0.113.42"))
        self.assertIn("Internal", classify_rfc_ip("192.0.2.99"))

    def test_canonical_actions_and_results(self):
        """Verify actions and results are mapped to standardized security ontology."""
        actions = {e.canonical_action for e in self.events}
        expected_actions = {
            "AUTHENTICATION_ATTEMPT",
            "SECURITY_CONTROL_LOCKOUT",
            "RATE_LIMIT_ENFORCEMENT",
            "SESSION_TOKEN_REFRESH"
        }
        self.assertTrue(expected_actions.issubset(actions))

        results = {e.canonical_result for e in self.events}
        self.assertIn("SUCCESS", results)
        self.assertIn("FAILURE", results)
        self.assertIn("BLOCKED", results)

    def test_detection_rules_structure_and_matching(self):
        """Verify all 4 core Task-3 detection rules are defined and marked as matched."""
        self.assertEqual(len(self.rules), 4)
        rule_ids = {r["rule_id"] for r in self.rules}
        self.assertEqual(rule_ids, {"RULE-SPRAY-01", "RULE-BF-01", "RULE-ANOMALY-01", "RULE-DEVICE-01"})

        for r in self.rules:
            self.assertTrue(r["matched_in_dataset"], f"Rule {r['rule_id']} should have matched in dataset")
            self.assertIn("mitre_id", r)
            self.assertIn("logic_condition", r)
            self.assertIn("evidence_match", r)

    def test_targeted_brute_force_correlation(self):
        """Verify brute-force campaign against stu-117 is captured."""
        bf_events = [e for e in self.events if e.user_id == "stu-117" and e.canonical_result == "FAILURE"]
        self.assertEqual(len(bf_events), 3, "stu-117 should have exactly 3 consecutive failures")
        
        # Verify lockout event follows
        lockout = [e for e in self.events if e.user_id == "stu-117" and e.canonical_action == "SECURITY_CONTROL_LOCKOUT"]
        self.assertEqual(len(lockout), 1, "Lockout security control should be logged for stu-117")

    def test_password_spray_correlation(self):
        """Verify horizontal password spray from 203.0.113.42 is identified."""
        spray_events = [e for e in self.events if e.source_ip == "203.0.113.42" and e.raw_event == "password_login"]
        self.assertEqual(len(spray_events), 4, "Attacker should have sprayed 4 student accounts")
        sprayed_users = {e.user_id for e in spray_events}
        self.assertEqual(sprayed_users, {"stu-209", "stu-311", "stu-415", "stu-502"})

        # Verify rate limit event follows
        rate_limit = [e for e in self.events if e.source_ip == "203.0.113.42" and e.canonical_action == "RATE_LIMIT_ENFORCEMENT"]
        self.assertEqual(len(rate_limit), 1, "Rate limiting should be enforced against 203.0.113.42")

    def test_compromise_anomaly_detection(self):
        """Verify post-spray login on stu-311 is flagged as high-risk anomaly."""
        stu_311_events = [e for e in self.events if e.user_id == "stu-311"]
        self.assertEqual(len(stu_311_events), 2, "stu-311 should appear twice (spray probe + subsequent login)")
        
        login_evt = stu_311_events[1]
        self.assertEqual(login_evt.canonical_result, "SUCCESS")
        self.assertIn("RULE-ANOMALY-01", login_evt.triggered_rules)
        self.assertIn("CRITICAL ANOMALY", login_evt.assumption)

    def test_evidence_vs_assumption_separation(self):
        """Verify that every event strictly distinguishes factual telemetry from analyst inferences."""
        for e in self.events:
            self.assertTrue(len(e.evidence.strip()) > 10, f"Event {e.event_id} missing telemetry evidence")
            self.assertTrue(len(e.assumption.strip()) > 10, f"Event {e.event_id} missing analytical assumption")
            self.assertNotEqual(e.evidence, e.assumption, f"Evidence and assumption must differ for {e.event_id}")

    def test_containment_and_logging_controls(self):
        """Verify actionable containment and improved logging recommendations."""
        self.assertIn("containment_controls", self.recs)
        self.assertIn("improved_logging_controls", self.recs)
        
        cont_ids = [c["id"] for c in self.recs["containment_controls"]]
        self.assertIn("CONT-01", cont_ids)
        self.assertIn("CONT-02", cont_ids)
        self.assertIn("CONT-03", cont_ids)

        log_ids = [l["id"] for l in self.recs["improved_logging_controls"]]
        self.assertIn("LOG-01", log_ids)
        self.assertIn("LOG-02", log_ids)
        self.assertIn("LOG-03", log_ids)

    def test_report_exporters(self):
        """Verify markdown and HTML formatters generate valid, complete documents."""
        md = format_task3_markdown(self.events, self.rules, self.recs)
        self.assertIn("# Task-3: Security Log Investigation Report", md)
        self.assertIn("RULE-SPRAY-01", md)
        self.assertIn("RULE-BF-01", md)
        self.assertIn("stu-311", md)

        html = format_task3_html(self.events, self.rules, self.recs)
        self.assertIn("<!DOCTYPE html>", html)
        self.assertIn("Task-3: Security Log Investigation Report", html)
        self.assertIn("LOG-EVT-012", html)

if __name__ == "__main__":
    unittest.main()
