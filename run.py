#!/usr/bin/env python3
"""
Single-command launcher for the Cybersecurity Defensive Analysis Lab.
Starts the local SOC dashboard web application and defensive analysis engine.
"""

import os
import sys
import webbrowser
import threading
import time
from pathlib import Path

# Ensure project root is in sys.path
BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from app.config import DATA_DIR
from app.server import run_server

def ensure_datasets_exist():
    required_files = [
        "synthetic_auth_logs.csv",
        "sample_brute_force.csv",
        "sample_password_spray.csv",
        "sample_user_mistakes.csv",
        "sample_malformed_edge.csv"
    ]
    missing = [f for f in required_files if not (DATA_DIR / f).exists()]
    if missing:
        print("[*] Generating synthetic security datasets...")
        try:
            import scripts.generate_synthetic_data as gen
            gen.generate_comprehensive_dataset()
            gen.generate_targeted_brute_force_dataset()
            gen.generate_password_spray_dataset()
            gen.generate_user_mistakes_dataset()
            gen.generate_malformed_edge_dataset()
            print("[+] Datasets generated successfully.")
        except Exception as e:
            print(f"[!] Warning generating datasets: {e}")

def main():
    ensure_datasets_exist()
    host = os.environ.get("LAB_HOST", "127.0.0.1")
    port = int(os.environ.get("LAB_PORT", 8000))
    url = f"http://{host}:{port}/"

    print("=" * 72)
    print("      CYBERSECURITY DEFENSIVE ANALYSIS LAB - SOC DASHBOARD")
    print("        EdVyro Cyber Security Internship Deliverable")
    print("=" * 72)
    print(f"[+] Lab Environment:       Localhost / VM Isolated Network")
    print(f"[+] Compliance Boundary:   DEFENSIVE ONLY (No Offensive Scans/Payloads)")
    print(f"[+] Web Interface:         {url}")
    print(f"[+] Datasets Location:     {DATA_DIR}")
    print("=" * 72)
    print("[*] Press Ctrl+C to terminate the lab server.\n")

    if "--open" in sys.argv:
        def open_browser():
            time.sleep(1.0)
            webbrowser.open(url)
        threading.Thread(target=open_browser, daemon=True).start()

    run_server(host, port)

if __name__ == "__main__":
    main()
