import os
import sys
import json
import mimetypes
import urllib.parse
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from typing import Dict, Any, Optional

from app.config import state, DATA_DIR, STATIC_DIR
from app.core.analyzer import analyze_authentication_dataset
from app.core.report_generator import generate_incident_report, format_report_markdown, format_report_html
from app.core.auth_service import auth_service
from app.core.task3_investigation import (
    normalize_task3_log, get_task3_detection_rules, get_task3_recommendations,
    format_task3_markdown, format_task3_html
)

PRESET_FILES = {
    "full_synthetic": ("synthetic_auth_logs.csv", "Comprehensive SOC Dataset (400+ records, multiple attacks & user errors)"),
    "targeted_brute_force": ("sample_brute_force.csv", "Targeted Brute-Force Dataset (Vertical dictionary attack on single user)"),
    "password_spray": ("sample_password_spray.csv", "Horizontal Password Spraying Dataset (Single IP sweeping student accounts)"),
    "user_mistakes": ("sample_user_mistakes.csv", "Benign User Typing Mistakes & Recovery Dataset"),
    "malformed_edge_cases": ("sample_malformed_edge.csv", "Edge Cases (Malformed rows, missing fields, duplicates)"),
    "live_portal_auth": ("live_portal_auth.csv", "Live Portal Telemetry (Real-time student portal logins & attacks)"),
    "task3_investigation": ("task3_synthetic_auth_log.csv", "Task-3 Security Log Investigation Dataset (Spray, Brute-Force & Anomaly)"),
}

class DefensiveLabHTTPHandler(BaseHTTPRequestHandler):
    server_version = "CyberDefenseLab/1.0"

    def end_headers(self):
        # Enable CORS for local testing
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Requested-With")
        super().end_headers()

    def do_OPTIONS(self):
        self.send_response(204)
        self.end_headers()

    def get_cookie(self, name: str) -> Optional[str]:
        cookie_header = self.headers.get("Cookie", "")
        if not cookie_header:
            return None
        cookies = [c.strip() for c in cookie_header.split(";")]
        for c in cookies:
            if c.startswith(f"{name}="):
                return c.split(f"{name}=", 1)[1]
        return None

    def send_json(self, data: Any, status_code: int = 200, extra_headers: Optional[Dict[str, str]] = None):
        body = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def send_text(self, text: str, status_code: int = 200, content_type: str = "text/plain; charset=utf-8", filename: Optional[str] = None):
        body = text.encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(body)

    def send_file(self, file_path: Path):
        if not file_path.is_file():
            self.send_error(404, "File Not Found")
            return
        mime_type, _ = mimetypes.guess_type(str(file_path))
        if not mime_type:
            mime_type = "application/octet-stream"
        
        try:
            with open(file_path, "rb") as f:
                content = f.read()
            self.send_response(200)
            self.send_header("Content-Type", f"{mime_type}; charset=utf-8" if "text" in mime_type or "javascript" in mime_type or "json" in mime_type else mime_type)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(content)
        except Exception as e:
            self.send_error(500, f"Error reading file: {str(e)}")

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        # Health
        if path == "/health":
            self.send_json({
                "status": "healthy",
                "service": "Cybersecurity Defensive Analysis Lab",
                "mode": "Defensive SOC Operation (Localhost / VM Isolated)",
                "active_dataset": state.last_uploaded_filename
            })
            return

        # Student Portal UI
        if path == "/portal" or path == "/portal.html":
            self.send_file(STATIC_DIR / "portal.html")
            return

        # Student Session Check API
        if path == "/api/auth/session":
            token = self.get_cookie("session_id")
            if not token:
                auth_header = self.headers.get("Authorization", "")
                if auth_header.startswith("Bearer "):
                    token = auth_header.split("Bearer ", 1)[1].strip()

            session = auth_service.get_session(token) if token else None
            if session:
                self.send_json({
                    "authenticated": True,
                    "user": {
                        "username": session["username"],
                        "email": session["email"],
                        "role": session["role"]
                    },
                    "session": {
                        "created_at": session["created_at"],
                        "expires_at": session["expires_at"],
                        "ip": session.get("ip", "127.0.0.1")
                    }
                })
            else:
                self.send_json({"authenticated": False, "user": None})
            return

        # Task-3 Security Log Investigation API
        if path == "/api/task3/investigation":
            events = normalize_task3_log()
            rules = get_task3_detection_rules()
            recs = get_task3_recommendations()
            self.send_json({
                "events": [e.to_dict() for e in events],
                "detection_rules": rules,
                "recommendations": recs,
                "summary": {
                    "total_events": len(events),
                    "unique_users": len(set(e.user_id for e in events)),
                    "unique_ips": len(set(e.source_ip for e in events)),
                    "brute_force_targets": ["stu-117"],
                    "spray_targets": ["stu-209", "stu-311", "stu-415", "stu-502"],
                    "compromise_anomaly": "stu-311"
                }
            })
            return

        # Task-3 Report Markdown Export
        if path == "/api/task3/export/markdown":
            events = normalize_task3_log()
            rules = get_task3_detection_rules()
            recs = get_task3_recommendations()
            md = format_task3_markdown(events, rules, recs)
            self.send_text(md, filename="Task3_Security_Log_Investigation.md")
            return

        # Task-3 Report HTML Export
        if path == "/api/task3/export/html":
            events = normalize_task3_log()
            rules = get_task3_detection_rules()
            recs = get_task3_recommendations()
            html = format_task3_html(events, rules, recs)
            self.send_text(html, content_type="text/html; charset=utf-8")
            return

        # Presets list
        if path == "/api/logs/presets":
            presets = []
            for pid, (fname, desc) in PRESET_FILES.items():
                fpath = DATA_DIR / fname
                exists = fpath.exists()
                size_kb = round(fpath.stat().st_size / 1024, 1) if exists else 0
                presets.append({
                    "id": pid,
                    "filename": fname,
                    "description": desc,
                    "available": exists,
                    "size_kb": size_kb
                })
            self.send_json({"presets": presets})
            return

        # Current Analysis
        if path == "/api/logs/current":
            if not state.current_analysis:
                # Load default synthetic dataset if exists
                default_file = DATA_DIR / "synthetic_auth_logs.csv"
                if default_file.exists():
                    raw_text = default_file.read_text(encoding="utf-8", errors="replace")
                    state.current_analysis = analyze_authentication_dataset(raw_text, "synthetic_auth_logs.csv")
                    state.last_uploaded_filename = "synthetic_auth_logs.csv"
            if state.current_analysis:
                self.send_json(state.current_analysis.to_dict())
            else:
                self.send_json({"error": "No dataset loaded"}, status_code=404)
            return

        # Threat models
        if path == "/api/threat-model":
            if state.current_analysis:
                self.send_json([tm.to_dict() for tm in state.current_analysis.threat_models])
            else:
                self.send_json([])
            return

        # Recommendations
        if path == "/api/recommendations":
            if state.current_analysis:
                self.send_json([r.to_dict() for r in state.current_analysis.recommendations])
            else:
                self.send_json([])
            return

        # Generate Report JSON
        if path == "/api/reports/generate":
            if not state.current_analysis:
                self.send_json({"error": "No active dataset loaded"}, status_code=400)
                return
            analyst = query.get("analyst_name", ["SOC Defensive Lead"])[0]
            report = generate_incident_report(
                baseline=state.current_analysis.baseline,
                clusters=state.current_analysis.attack_clusters,
                recommendations=state.current_analysis.recommendations,
                threat_models=state.current_analysis.threat_models,
                analyst_name=analyst
            )
            self.send_json(report.to_dict())
            return

        # Export Report Markdown
        if path == "/api/reports/export/markdown":
            if not state.current_analysis:
                self.send_text("No active dataset loaded", status_code=400)
                return
            analyst = query.get("analyst_name", ["SOC Defensive Lead"])[0]
            report = generate_incident_report(
                baseline=state.current_analysis.baseline,
                clusters=state.current_analysis.attack_clusters,
                recommendations=state.current_analysis.recommendations,
                threat_models=state.current_analysis.threat_models,
                analyst_name=analyst
            )
            md_text = format_report_markdown(report)
            self.send_text(md_text, filename=f"Incident_Report_{report.report_id}.md")
            return

        # Export Report HTML
        if path == "/api/reports/export/html":
            if not state.current_analysis:
                self.send_text("No active dataset loaded", status_code=400)
                return
            analyst = query.get("analyst_name", ["SOC Defensive Lead"])[0]
            report = generate_incident_report(
                baseline=state.current_analysis.baseline,
                clusters=state.current_analysis.attack_clusters,
                recommendations=state.current_analysis.recommendations,
                threat_models=state.current_analysis.threat_models,
                analyst_name=analyst
            )
            full_html = format_report_html(report)
            self.send_text(full_html, content_type="text/html; charset=utf-8")
            return

        # Static assets
        if path == "/" or path == "/index.html":
            self.send_file(STATIC_DIR / "index.html")
            return
        
        if path.startswith("/static/"):
            rel_path = path[len("/static/"):]
            file_path = (STATIC_DIR / rel_path).resolve()
            if STATIC_DIR in file_path.parents or file_path == STATIC_DIR / rel_path:
                self.send_file(file_path)
            else:
                self.send_error(403, "Access Forbidden")
            return

        self.send_error(404, "Endpoint Not Found")

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        client_ip = self.client_address[0]
        user_agent = self.headers.get("User-Agent", "Unknown")

        # Student Registration API
        if path == "/api/auth/register":
            content_length = int(self.headers.get("Content-Length", 0))
            body_bytes = self.rfile.read(content_length) if content_length > 0 else b"{}"
            try:
                payload = json.loads(body_bytes.decode("utf-8"))
            except Exception:
                self.send_json({"error": "Invalid JSON payload", "success": False}, status_code=400)
                return

            username = payload.get("username", "")
            email = payload.get("email", "")
            password = payload.get("password", "")

            success, msg, code = auth_service.register(username, email, password, client_ip, user_agent)
            if success:
                self.send_json({"message": msg, "success": True}, status_code=code)
            else:
                self.send_json({"error": msg, "success": False}, status_code=code)
            return

        # Student Login API
        if path == "/api/auth/login":
            content_length = int(self.headers.get("Content-Length", 0))
            body_bytes = self.rfile.read(content_length) if content_length > 0 else b"{}"
            try:
                payload = json.loads(body_bytes.decode("utf-8"))
            except Exception:
                self.send_json({"error": "Invalid JSON payload", "success": False}, status_code=400)
                return

            username = payload.get("username", "")
            password = payload.get("password", "")

            success, msg, code, token, user = auth_service.login(username, password, client_ip, user_agent)
            if success:
                cookie_val = f"session_id={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=3600"
                self.send_json(
                    {"message": msg, "success": True, "user": user, "token": token},
                    status_code=200,
                    extra_headers={"Set-Cookie": cookie_val}
                )
            elif code == 429:
                self.send_json(
                    {"error": msg, "success": False},
                    status_code=429,
                    extra_headers={"Retry-After": "900"}
                )
            else:
                self.send_json({"error": msg, "success": False}, status_code=code)
            return

        # Student Logout API
        if path == "/api/auth/logout":
            token = self.get_cookie("session_id")
            if not token:
                auth_header = self.headers.get("Authorization", "")
                if auth_header.startswith("Bearer "):
                    token = auth_header.split("Bearer ", 1)[1].strip()

            if token:
                auth_service.logout(token, client_ip)

            clear_cookie = "session_id=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
            self.send_json({"message": "Logged out successfully", "success": True}, status_code=200, extra_headers={"Set-Cookie": clear_cookie})
            return

        # Reset Rate Limit API (Defensive Lab Testing Helper)
        if path == "/api/auth/reset-rate-limit":
            auth_service.ip_failures.clear()
            auth_service.user_failures.clear()
            self.send_json({"message": "Rate limits reset successfully", "success": True})
            return

        # Load preset: /api/logs/load-preset/{id}
        if path.startswith("/api/logs/load-preset/"):
            preset_id = path.replace("/api/logs/load-preset/", "").strip()
            if preset_id not in PRESET_FILES:
                self.send_json({"error": f"Preset '{preset_id}' not found"}, status_code=404)
                return
            fname, _ = PRESET_FILES[preset_id]
            fpath = DATA_DIR / fname
            if not fpath.exists():
                self.send_json({"error": f"Preset file '{fname}' does not exist"}, status_code=404)
                return
            content = fpath.read_text(encoding="utf-8", errors="replace")
            analysis = analyze_authentication_dataset(content, fname)
            state.current_analysis = analysis
            state.last_uploaded_filename = fname
            self.send_json(analysis.to_dict())
            return

        # Upload: /api/logs/upload
        if path == "/api/logs/upload":
            content_length = int(self.headers.get("Content-Length", 0))
            if content_length <= 0:
                self.send_json({"error": "Empty upload payload"}, status_code=400)
                return

            body = self.rfile.read(content_length)
            content_type = self.headers.get("Content-Type", "")

            filename = "uploaded_log.csv"
            csv_content = ""

            # Check if multipart form
            if "multipart/form-data" in content_type:
                # Simple robust multipart boundary extraction
                try:
                    boundary = content_type.split("boundary=")[1].strip().encode()
                    parts = body.split(b"--" + boundary)
                    for part in parts:
                        if b"filename=" in part:
                            header_part, file_body = part.split(b"\r\n\r\n", 1)
                            file_body = file_body.rstrip(b"\r\n--")
                            csv_content = file_body.decode("utf-8", errors="replace")
                            # Extract filename
                            for line in header_part.split(b"\r\n"):
                                if b"filename=" in line:
                                    fname_part = line.split(b'filename="')[1].split(b'"')[0]
                                    filename = fname_part.decode("utf-8", errors="replace")
                            break
                except Exception as e:
                    self.send_json({"error": f"Multipart parse error: {str(e)}"}, status_code=400)
                    return
            elif "application/json" in content_type:
                try:
                    payload = json.loads(body.decode("utf-8"))
                    csv_content = payload.get("content", "")
                    filename = payload.get("filename", "uploaded_log.csv")
                except Exception as e:
                    self.send_json({"error": f"Invalid JSON payload: {str(e)}"}, status_code=400)
                    return
            else:
                # Raw CSV text
                csv_content = body.decode("utf-8", errors="replace")

            analysis = analyze_authentication_dataset(csv_content, filename)
            state.current_analysis = analysis
            state.last_uploaded_filename = filename
            self.send_json(analysis.to_dict())
            return

        self.send_error(404, "Endpoint Not Found")

def run_server(host: str = "127.0.0.1", port: int = 8000):
    server_address = (host, port)
    httpd = ThreadingHTTPServer(server_address, DefensiveLabHTTPHandler)
    print(f"[*] Cybersecurity Defensive Analysis Lab running at http://{host}:{port}/")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Stopping server...")
        httpd.shutdown()

if __name__ == "__main__":
    host = os.environ.get("LAB_HOST", "127.0.0.1")
    port = int(os.environ.get("LAB_PORT", 8000))
    run_server(host, port)
