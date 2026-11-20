import unittest
import threading
import time
import json
import urllib.request
import urllib.error

from app.server import run_server, ThreadingHTTPServer, DefensiveLabHTTPHandler

TEST_PORT = 8912

class TestAPIServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", TEST_PORT), DefensiveLabHTTPHandler)
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        time.sleep(0.5)

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def test_health_endpoint(self):
        url = f"http://127.0.0.1:{TEST_PORT}/health"
        with urllib.request.urlopen(url) as response:
            self.assertEqual(response.status, 200)
            data = json.loads(response.read().decode("utf-8"))
            self.assertEqual(data["status"], "healthy")
            self.assertIn("Cybersecurity Defensive Analysis Lab", data["service"])

    def test_presets_endpoint(self):
        url = f"http://127.0.0.1:{TEST_PORT}/api/logs/presets"
        with urllib.request.urlopen(url) as response:
            self.assertEqual(response.status, 200)
            data = json.loads(response.read().decode("utf-8"))
            self.assertIn("presets", data)
            self.assertGreaterEqual(len(data["presets"]), 4)

    def test_load_preset_and_current(self):
        url_load = f"http://127.0.0.1:{TEST_PORT}/api/logs/load-preset/full_synthetic"
        req = urllib.request.Request(url_load, data=b"", method="POST")
        with urllib.request.urlopen(req) as response:
            self.assertEqual(response.status, 200)
            data = json.loads(response.read().decode("utf-8"))
            self.assertIn("baseline", data)
            self.assertGreater(data["baseline"]["total_attempts"], 100)
            self.assertGreaterEqual(len(data["attack_clusters"]), 1)

        url_curr = f"http://127.0.0.1:{TEST_PORT}/api/logs/current"
        with urllib.request.urlopen(url_curr) as response:
            self.assertEqual(response.status, 200)
            curr = json.loads(response.read().decode("utf-8"))
            self.assertEqual(curr["dataset_name"], "synthetic_auth_logs.csv")

    def test_threat_models_and_recommendations(self):
        # Threat model endpoint
        with urllib.request.urlopen(f"http://127.0.0.1:{TEST_PORT}/api/threat-model") as response:
            self.assertEqual(response.status, 200)
            tms = json.loads(response.read().decode("utf-8"))
            self.assertGreaterEqual(len(tms), 4)

        # Recommendations endpoint
        with urllib.request.urlopen(f"http://127.0.0.1:{TEST_PORT}/api/recommendations") as response:
            self.assertEqual(response.status, 200)
            recs = json.loads(response.read().decode("utf-8"))
            self.assertGreaterEqual(len(recs), 5)

    def test_report_generation_and_exports(self):
        # Report JSON
        with urllib.request.urlopen(f"http://127.0.0.1:{TEST_PORT}/api/reports/generate?analyst_name=SOC_Lead_Test") as response:
            self.assertEqual(response.status, 200)
            rep = json.loads(response.read().decode("utf-8"))
            self.assertIn("report_id", rep)
            self.assertEqual(rep["analyst_name"], "SOC_Lead_Test")

        # Report Markdown
        with urllib.request.urlopen(f"http://127.0.0.1:{TEST_PORT}/api/reports/export/markdown") as response:
            self.assertEqual(response.status, 200)
            text = response.read().decode("utf-8")
            self.assertIn("# Student Portal Defensive Authentication Security Incident Report", text)

        # Report HTML
        with urllib.request.urlopen(f"http://127.0.0.1:{TEST_PORT}/api/reports/export/html") as response:
            self.assertEqual(response.status, 200)
            html = response.read().decode("utf-8")
            self.assertIn("<!DOCTYPE html>", html)
            self.assertIn("Authorization & Compliance Confirmation:", html)

if __name__ == "__main__":
    unittest.main()
