"""
Automated Test Suite for Cyber Security Task-2: Secure Authentication Lab
Covers:
1. Password hashing (PBKDF2-HMAC-SHA256, 600,000 iterations, unique salts).
2. Server-side input validation (username regex, email RFC 5322, password complexity).
3. Session management (cryptographically random tokens, expiry, explicit logout invalidation).
4. Ingress rate limiting (5 attempts threshold, 6th attempt HTTP 429 with Retry-After).
5. Generic authentication error messages (preventing username enumeration).
6. SQL injection resistance (parameterized queries).
"""

import unittest
import time
from pathlib import Path
from app.core.auth_service import SecureAuthService

class TestSecureAuthenticationService(unittest.TestCase):
    def setUp(self):
        # Use isolated in-memory SQLite database for zero-disk lock contention on Windows
        self.auth = SecureAuthService(db_path=":memory:")

    def test_password_hashing_and_verification(self):
        pwd = "TestPassphrase2026!#"
        salt_hex, hash_hex = self.auth.hash_password(pwd)
        self.assertEqual(len(bytes.fromhex(salt_hex)), 32)
        self.assertEqual(len(bytes.fromhex(hash_hex)), 32)

        # Verification with correct password
        self.assertTrue(self.auth.verify_password(pwd, salt_hex, hash_hex))

        # Verification with wrong password
        self.assertFalse(self.auth.verify_password("WrongPassword123!", salt_hex, hash_hex))

        # Verification that identical passwords produce distinct salts & hashes
        salt_2, hash_2 = self.auth.hash_password(pwd)
        self.assertNotEqual(salt_hex, salt_2)
        self.assertNotEqual(hash_hex, hash_2)

    def test_server_side_input_validation(self):
        # Valid user
        ok, err = self.auth.validate_input("valid_student", "student@university.edu", "StrongPass2026!#")
        self.assertTrue(ok)
        self.assertIsNone(err)

        # Invalid username (too short, special chars)
        ok, err = self.auth.validate_input("ab", "student@university.edu", "StrongPass2026!#")
        self.assertFalse(ok)
        self.assertIn("Username", err)

        ok, err = self.auth.validate_input("user<script>", "student@university.edu", "StrongPass2026!#")
        self.assertFalse(ok)

        # Invalid email
        ok, err = self.auth.validate_input("student_one", "not-an-email", "StrongPass2026!#")
        self.assertFalse(ok)
        self.assertIn("email", err.lower())

        # Weak password (under 10 chars)
        ok, err = self.auth.validate_input("student_one", "student@university.edu", "Short1!")
        self.assertFalse(ok)
        self.assertIn("at least 10 characters", err)

        # Missing uppercase / number / symbol
        ok, err = self.auth.validate_input("student_one", "student@university.edu", "lowercaseonly1234")
        self.assertFalse(ok)

        # Common password blacklist rejection
        ok, err = self.auth.validate_input("student_one", "student@university.edu", "password123")
        self.assertFalse(ok)

    def test_valid_user_registration_and_login(self):
        # Register
        success, msg, code = self.auth.register("alice_smith", "alice@university.edu", "AliceSecure2026!*", ip="192.0.2.10")
        self.assertTrue(success)
        self.assertEqual(code, 201)

        # Duplicate registration rejection
        dup_success, dup_msg, dup_code = self.auth.register("alice_smith", "alice@university.edu", "AliceSecure2026!*", ip="192.0.2.10")
        self.assertFalse(dup_success)
        self.assertEqual(dup_code, 409)

        # Successful login
        login_ok, login_msg, login_code, token, user = self.auth.login("alice_smith", "AliceSecure2026!*", ip="192.0.2.10")
        self.assertTrue(login_ok)
        self.assertEqual(login_code, 200)
        self.assertIsNotNone(token)
        self.assertEqual(user["username"], "alice_smith")
        self.assertEqual(user["email"], "alice@university.edu")

    def test_generic_authentication_errors_prevent_enumeration(self):
        # Test 1: Non-existent user
        ok1, msg1, code1, _, _ = self.auth.login("non_existent_ghost_999", "SomePassword123!", ip="198.51.100.1")
        self.assertFalse(ok1)
        self.assertEqual(code1, 401)
        self.assertEqual(msg1, "Invalid username or password.")

        # Test 2: Existing user with incorrect password
        ok2, msg2, code2, _, _ = self.auth.login("student_demo", "WrongPassphrase123!", ip="198.51.100.2")
        self.assertFalse(ok2)
        self.assertEqual(code2, 401)
        self.assertEqual(msg2, "Invalid username or password.")

        # Confirm identical generic response strings
        self.assertEqual(msg1, msg2)

    def test_rate_limiting_and_brute_force_controls(self):
        ip = "203.0.113.50"
        user = "student_demo"

        # 5 failed attempts allowed
        for i in range(5):
            ok, msg, code, _, _ = self.auth.login(user, f"bad_pwd_{i}", ip=ip)
            self.assertFalse(ok)
            self.assertEqual(code, 401)

        # 6th attempt must be rejected with HTTP 429
        ok6, msg6, code6, _, _ = self.auth.login(user, "bad_pwd_6", ip=ip)
        self.assertFalse(ok6)
        self.assertEqual(code6, 429)
        self.assertIn("Too many failed login attempts", msg6)

    def test_session_lifecycle_and_expiry(self):
        # Login
        ok, msg, code, token, _ = self.auth.login("student_demo", "DemoStudent2026!#", ip="127.0.0.1")
        self.assertTrue(ok)
        self.assertIsNotNone(token)

        # Validate active session
        sess = self.auth.get_session(token)
        self.assertIsNotNone(sess)
        self.assertEqual(sess["username"], "student_demo")

        # Explicit logout invalidation
        logged_out = self.auth.logout(token, ip="127.0.0.1")
        self.assertTrue(logged_out)

        # Validate token is now invalidated on server side
        sess_after = self.auth.get_session(token)
        self.assertIsNone(sess_after)

        # Test expired session handling
        ok2, _, _, token2, _ = self.auth.login("student_demo", "DemoStudent2026!#", ip="127.0.0.1")
        self.auth.sessions[token2]["expires_at"] = time.time() - 10  # force expired
        self.assertIsNone(self.auth.get_session(token2))

    def test_sql_injection_resistance(self):
        # Attempt standard SQL injection payloads
        injection_user = "' OR '1'='1"
        ok, msg, code, _, _ = self.auth.login(injection_user, "' OR '1'='1", ip="192.0.2.99")
        self.assertFalse(ok)
        self.assertEqual(code, 401)
        self.assertEqual(msg, "Invalid username or password.")

if __name__ == "__main__":
    unittest.main()
