"""
Secure Authentication Service (Task-2)
Implements:
1. Safe password storage using PBKDF2-HMAC-SHA256 (600,000 iterations per NIST SP 800-63B).
2. Server-side input validation & strong password policy enforcement.
3. Secure session management (cryptographically random tokens, HttpOnly/SameSite cookies, expiry).
4. Ingress Rate Limiting (leaky-bucket per IP and per username).
5. Generic authentication error messages & constant-time password comparisons.
6. Parameterized SQLite database for user storage.
7. Real-time defensive telemetry logging into the SOC analyzer.
"""

import os
import re
import hmac
import hashlib
import secrets
import sqlite3
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, Any, Optional, Tuple, List

from app.config import DATA_DIR, state
from app.core.analyzer import analyze_authentication_dataset

DB_PATH = DATA_DIR / "secure_auth.db"
LIVE_LOG_PATH = DATA_DIR / "live_portal_auth.csv"

# Minimum 10 chars, uppercase, lowercase, number, special char
PASSWORD_REGEX = re.compile(r'^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&#^()_\-+=\[\]{}|~`.,<>;:]).{10,128}$')
USERNAME_REGEX = re.compile(r'^[a-zA-Z0-9_.]{3,30}$')
EMAIL_REGEX = re.compile(r'^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$')

COMMON_PASSWORDS_BLACKLIST = {
    "password", "password123", "password1234", "admin12345", "welcome123", "welcome2026",
    "student123", "student2026", "campusfall2026!", "campus2026!", "1234567890", "letmein123"
}

# Rate limit configuration
RATE_LIMIT_MAX_ATTEMPTS = 5
RATE_LIMIT_WINDOW_SECONDS = 900  # 15 minutes
SESSION_EXPIRY_SECONDS = 3600    # 1 hour

class SecureAuthService:
    def __init__(self, db_path: Any = DB_PATH):
        self.db_path = db_path
        self._mem_conn = None
        if str(db_path) == ":memory:":
            self._mem_conn = sqlite3.connect(":memory:", check_same_thread=False)
            self._mem_conn.row_factory = sqlite3.Row
        self._init_db()
        self._init_live_log()
        # In-memory sessions: session_id -> { "user_id": int, "username": str, "email": str, "created_at": float, "expires_at": float, "ip": str }
        self.sessions: Dict[str, Dict[str, Any]] = {}
        # In-memory rate limiting: key (ip or user) -> list of failure timestamps
        self.ip_failures: Dict[str, List[float]] = {}
        self.user_failures: Dict[str, List[float]] = {}

    def _get_connection(self) -> sqlite3.Connection:
        if self._mem_conn:
            return self._mem_conn
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        with self._get_connection() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    role TEXT DEFAULT 'student',
                    created_at TEXT NOT NULL
                )
            """)
            conn.commit()

        # Seed default test student if not exists
        self._seed_default_users()

    def _init_live_log(self):
        if not LIVE_LOG_PATH.exists():
            LIVE_LOG_PATH.write_text("timestamp,source_ip,username,status,user_agent,failure_reason\n", encoding="utf-8")

    def _seed_default_users(self):
        with self._get_connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT id FROM users WHERE username = ?", ("student_demo",))
            if not cur.fetchone():
                salt, pwd_hash = self.hash_password("DemoStudent2026!#")
                now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                cur.execute(
                    "INSERT INTO users (username, email, password_hash, salt, role, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    ("student_demo", "student_demo@university.edu", pwd_hash, salt, "student", now)
                )
                salt_admin, pwd_hash_admin = self.hash_password("SuperSecAdmin2026!*")
                cur.execute(
                    "INSERT INTO users (username, email, password_hash, salt, role, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    ("admin_demo", "admin_demo@university.edu", pwd_hash_admin, salt_admin, "admin", now)
                )
                conn.commit()

    @staticmethod
    def hash_password(password: str) -> Tuple[str, str]:
        """
        Hashes password using PBKDF2-HMAC-SHA256 with 600,000 iterations and a 32-byte cryptographically secure salt.
        Returns: (salt_hex, hash_hex)
        """
        salt = secrets.token_bytes(32)
        key = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            iterations=600000
        )
        return salt.hex(), key.hex()

    @staticmethod
    def verify_password(password: str, salt_hex: str, hash_hex: str) -> bool:
        """
        Verifies password in constant-time to resist timing side-channel attacks.
        """
        try:
            salt = bytes.fromhex(salt_hex)
            expected_key = bytes.fromhex(hash_hex)
            computed_key = hashlib.pbkdf2_hmac(
                "sha256",
                password.encode("utf-8"),
                salt,
                iterations=600000
            )
            return hmac.compare_digest(computed_key, expected_key)
        except Exception:
            return False

    def validate_input(self, username: str, email: str, password: str) -> Tuple[bool, Optional[str]]:
        """
        Validates username, email, and password complexity.
        """
        if not username or not USERNAME_REGEX.match(username):
            return False, "Username must be 3-30 characters long and contain only letters, numbers, underscores, and dots."

        if not email or not EMAIL_REGEX.match(email):
            return False, "Invalid email address format."

        if not password or len(password) < 10:
            return False, "Password must be at least 10 characters long."

        if not PASSWORD_REGEX.match(password):
            return False, "Password must include at least one uppercase letter, one lowercase letter, one number, and one special character."

        if password.lower() in COMMON_PASSWORDS_BLACKLIST:
            return False, "Password is too common and easily guessed. Please select a stronger passphrase."

        return True, None

    def check_rate_limit(self, ip: str, username: str) -> Tuple[bool, int]:
        """
        Checks if IP or username has exceeded allowed failed attempts.
        Returns (is_allowed: bool, retry_after_seconds: int)
        """
        now = time.time()
        cutoff = now - RATE_LIMIT_WINDOW_SECONDS

        # Clean old timestamps
        ip_attempts = [t for t in self.ip_failures.get(ip, []) if t > cutoff]
        self.ip_failures[ip] = ip_attempts

        user_attempts = [t for t in self.user_failures.get(username, []) if t > cutoff]
        self.user_failures[username] = user_attempts

        if len(ip_attempts) >= RATE_LIMIT_MAX_ATTEMPTS:
            oldest = ip_attempts[0]
            retry_after = max(int(oldest + RATE_LIMIT_WINDOW_SECONDS - now), 1)
            return False, retry_after

        if len(user_attempts) >= RATE_LIMIT_MAX_ATTEMPTS:
            oldest = user_attempts[0]
            retry_after = max(int(oldest + RATE_LIMIT_WINDOW_SECONDS - now), 1)
            return False, retry_after

        return True, 0

    def record_failure(self, ip: str, username: str):
        now = time.time()
        self.ip_failures.setdefault(ip, []).append(now)
        if username:
            self.user_failures.setdefault(username, []).append(now)

    def record_success(self, ip: str, username: str):
        # Reset user failure counter on successful legitimate login
        if username in self.user_failures:
            self.user_failures[username] = []

    def log_event(self, ip: str, username: str, status: str, user_agent: str = "Unknown", reason: str = ""):
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        sanitized_ua = user_agent.replace(",", " ").replace('"', '')[:100]
        sanitized_reason = reason.replace(",", " ").replace('"', '')[:100]
        sanitized_user = username.replace(",", " ").replace('"', '')[:50]
        sanitized_ip = ip.replace(",", " ").replace('"', '')[:45]

        row = f'{now_str},{sanitized_ip},{sanitized_user},{status},"{sanitized_ua}","{sanitized_reason}"\n'
        try:
            with open(LIVE_LOG_PATH, "a", encoding="utf-8") as f:
                f.write(row)
        except Exception:
            pass

    def register(self, username: str, email: str, password: str, ip: str = "127.0.0.1", ua: str = "Unknown") -> Tuple[bool, str, int]:
        """
        Registers a new student user.
        Returns (success: bool, message: str, status_code: int)
        """
        valid, err_msg = self.validate_input(username, email, password)
        if not valid:
            return False, err_msg, 400

        salt, pwd_hash = self.hash_password(password)
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        try:
            with self._get_connection() as conn:
                cur = conn.cursor()
                cur.execute(
                    "INSERT INTO users (username, email, password_hash, salt, role, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (username.strip(), email.strip().lower(), pwd_hash, salt, "student", now_str)
                )
                conn.commit()
            self.log_event(ip, username, "SUCCESS", ua, "User account registered")
            return True, "Account registered successfully. You can now log in.", 201
        except sqlite3.IntegrityError:
            return False, "Username or email is already registered.", 409
        except Exception as e:
            return False, f"Server error: {str(e)}", 500

    def login(self, username: str, password: str, ip: str = "127.0.0.1", ua: str = "Unknown") -> Tuple[bool, str, int, Optional[str], Optional[Dict[str, Any]]]:
        """
        Authenticates user with rate limiting, constant-time checks, and generic errors.
        Returns: (success: bool, message: str, status_code: int, session_token: Optional[str], user_info: Optional[dict])
        """
        # 1. Enforce rate limit
        allowed, retry_after = self.check_rate_limit(ip, username)
        if not allowed:
            self.log_event(ip, username, "LOCKED", ua, f"Rate limit exceeded (HTTP 429). Retry after {retry_after}s")
            return False, f"Too many failed login attempts. Please wait {retry_after} seconds before trying again.", 429, None, None

        # 2. Lookup user
        user_row = None
        with self._get_connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT id, username, email, password_hash, salt, role FROM users WHERE username = ?", (username.strip(),))
            user_row = cur.fetchone()

        # 3. Constant-time password verification to prevent user enumeration
        # If user does not exist, run a dummy PBKDF2 hash so timing remains indistinguishable
        if user_row is None:
            # Dummy hash to defeat timing side-channel
            self.verify_password("dummy_password_timing_pad", "00" * 32, "00" * 32)
            self.record_failure(ip, username)
            self.log_event(ip, username, "FAILURE", ua, "Invalid credentials: user not found")
            # GENERIC ERROR MESSAGE
            return False, "Invalid username or password.", 401, None, None

        # Verify password
        is_correct = self.verify_password(password, user_row["salt"], user_row["password_hash"])
        if not is_correct:
            self.record_failure(ip, username)
            self.log_event(ip, username, "FAILURE", ua, "Invalid credentials: password mismatch")
            # GENERIC ERROR MESSAGE (Identical to non-existent user!)
            return False, "Invalid username or password.", 401, None, None

        # 4. Success: issue cryptographically secure random session token
        self.record_success(ip, username)
        session_token = secrets.token_urlsafe(32)
        now_ts = time.time()
        session_data = {
            "user_id": user_row["id"],
            "username": user_row["username"],
            "email": user_row["email"],
            "role": user_row["role"],
            "created_at": now_ts,
            "expires_at": now_ts + SESSION_EXPIRY_SECONDS,
            "ip": ip,
            "user_agent": ua
        }
        self.sessions[session_token] = session_data
        self.log_event(ip, username, "SUCCESS", ua, "Authenticated session created")

        safe_user = {
            "username": user_row["username"],
            "email": user_row["email"],
            "role": user_row["role"]
        }
        return True, "Login successful.", 200, session_token, safe_user

    def get_session(self, session_token: str) -> Optional[Dict[str, Any]]:
        """
        Validates session token and checks expiry.
        """
        if not session_token or session_token not in self.sessions:
            return None

        sess = self.sessions[session_token]
        now = time.time()
        if now > sess["expires_at"]:
            # Expired: delete session
            del self.sessions[session_token]
            return None

        # Sliding window expiry extension on active request
        sess["expires_at"] = now + SESSION_EXPIRY_SECONDS
        return sess

    def logout(self, session_token: str, ip: str = "127.0.0.1") -> bool:
        """
        Invalidates active session token.
        """
        if session_token in self.sessions:
            sess = self.sessions.pop(session_token)
            self.log_event(ip, sess.get("username", "Unknown"), "SUCCESS", "", "Session explicitly terminated (logged out)")
            return True
        return False

# Global instance
auth_service = SecureAuthService()
