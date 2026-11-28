# Secure Authentication Service Specification (Task-2)

**Course:** EdVyro Cyber Security Internship — Task-2  
**System:** Student Portal Secure Authentication Service & Session Manager  
**Environment:** Localhost (`http://127.0.0.1:8000/portal`)  
**Standard Compliance:** NIST SP 800-63B (Digital Identity Guidelines), OWASP ASVS v4.0 (Authentication Verification Standard), OWASP Top 10 (A07:2021 Identification & Authentication Failures).

---

## 1. Objective and Architecture

Task-2 implements a production-grade, secure authentication service for the student portal. The service is resilient against brute-force attacks, credential enumeration, timing side-channels, session hijacking, and SQL injection.

```
                      Client (Browser / API Client)
                                  │
                                  ▼
      ┌────────────────────────────────────────────────────────┐
      │               HTTP Request Ingress Filter              │
      │ 1. IP & Username Rate Limiting (5 attempts / 15 mins)  │
      └───────────────────────────┬────────────────────────────┘
                                  │
                                  ▼
      ┌────────────────────────────────────────────────────────┐
      │          Server-Side Input Validation Engine           │
      │ • Username: regex ^[a-zA-Z0-9_.]{3,30}$                │
      │ • Email: RFC 5322 format validation                    │
      │ • Password: min 10 chars, uppercase, lowercase,        │
      │   digit, symbol, common password dictionary check      │
      └───────────────────────────┬────────────────────────────┘
                                  │
                                  ▼
      ┌────────────────────────────────────────────────────────┐
      │            Secure Password Verification                │
      │ • PBKDF2-HMAC-SHA256 with 600,000 iterations           │
      │ • 32-byte cryptographically secure random salt         │
      │ • Constant-time comparison (hmac.compare_digest)       │
      │ • Dummy hash on non-existent users (prevents timing)   │
      │ • Generic error: "Invalid username or password."       │
      └───────────────────────────┬────────────────────────────┘
                                  │
                                  ▼
      ┌────────────────────────────────────────────────────────┐
      │            Cryptographic Session Manager               │
      │ • secrets.token_urlsafe(32)                            │
      │ • Cookie: HttpOnly; SameSite=Strict; Path=/; Max-Age   │
      │ • 60-minute sliding window expiration                  │
      │ • Server-side invalidation on logout                   │
      └───────────────────────────┬────────────────────────────┘
                                  │
                                  ▼
      ┌────────────────────────────────────────────────────────┐
      │             Defensive Telemetry Dispatcher             │
      │ Appends structured events to live_portal_auth.csv      │
      │ Real-time ingestion into SOC Analysis Dashboard        │
      └────────────────────────────────────────────────────────┘
```

---

## 2. Implementation Breakdown

### Step 1: Safe Password Storage & Server-Side Input Validation
- **Password Hashing**: Implemented in `app/core/auth_service.py` via `hashlib.pbkdf2_hmac("sha256", password, salt, 600000)`.
  - **Salt**: 32 bytes generated via `secrets.token_bytes(32)`.
  - **Iterations**: 600,000 iterations in compliance with OWASP & NIST SP 800-63B recommendations for PBKDF2.
- **Server-Side Input Validation**:
  - `validate_input(username, email, password)` enforces strict rules:
    - Username: `^[a-zA-Z0-9_.]{3,30}$` (alphanumeric, dots, underscores, no script tags).
    - Email: RFC 5322 regex validation.
    - Password Complexity: Minimum 10 characters, at least 1 uppercase, 1 lowercase, 1 digit, and 1 special character (`[@$!%*?&#^()_\-+=\[\]{}|~`.,<>;:]`).
    - Blacklist Rejection: Rejects common dictionary passwords (e.g. `password123`, `welcome2026`, `student2026`).

### Step 2: Secure Cookie Settings, Logout, and Session Expiry
- **Session Tokens**: Generated using `secrets.token_urlsafe(32)`, yielding 256 bits of cryptographic entropy.
- **Cookie Security Flags**:
  - `HttpOnly`: Prevents client-side JavaScript from accessing session cookies (mitigates Cross-Site Scripting / XSS cookie theft).
  - `SameSite=Strict`: Prevents cookies from being transmitted in cross-site requests (mitigates Cross-Site Request Forgery / CSRF).
  - `Path=/`: Restricts scope to application root.
  - `Max-Age=3600`: Sets session lifetime to 1 hour (3600 seconds).
- **Session Lifecycle & Expiry**:
  - Sliding expiration: Each authenticated request refreshes the expiration timestamp by up to 60 minutes.
  - Expired tokens are purged automatically upon lookup.
- **Explicit Logout**:
  - `POST /api/auth/logout` explicitly deletes the token from server-side memory and sets cookie `Max-Age=0` to clear it in the client browser.

### Step 3: Rate Limiting & Generic Authentication Errors
- **Ingress Rate Limiter**:
  - Sliding 15-minute window (`RATE_LIMIT_WINDOW_SECONDS = 900`).
  - Maximum 5 failed attempts per IP and per username (`RATE_LIMIT_MAX_ATTEMPTS = 5`).
  - 6th attempt returns **HTTP 429 Too Many Requests** accompanied by `Retry-After: <seconds>` response header.
- **Generic Error Messages (Anti-Enumeration)**:
  - Both non-existent usernames and incorrect passwords return the identical message:
    `"Invalid username or password."`
  - To prevent timing side-channel attacks from leaking whether a username exists, a dummy PBKDF2 hash computation is executed even when a username is not found in the database.

---

## 3. Automated Test Suite Results

The automated test suite in `tests/test_secure_auth.py` validates all core functionality and portfolio upgrade criteria:

```text
Ran 7 tests in 7.038s - OK
```

| Test Case | Method | Verification Description | Result |
| :--- | :--- | :--- | :--- |
| **Password Hashing** | `test_password_hashing_and_verification` | Verifies 32-byte salt, 32-byte key, verification logic, and salt uniqueness. | **PASS** |
| **Input Validation** | `test_server_side_input_validation` | Rejects short passwords, missing character sets, invalid emails, and blacklisted passwords. | **PASS** |
| **Valid Login & Registration** | `test_valid_user_registration_and_login` | Validates registration (201), duplicate rejection (409), and successful login (200). | **PASS** |
| **Generic Errors** | `test_generic_authentication_errors_prevent_enumeration` | Verifies identical 401 error message for non-existent users vs bad passwords. | **PASS** |
| **Rate Limiting** | `test_rate_limiting_and_brute_force_controls` | Confirms 5 attempts allowed and 6th attempt receives HTTP 429 with Retry-After. | **PASS** |
| **Session Lifecycle** | `test_session_lifecycle_and_expiry` | Tests valid token lookup, server-side invalidation on logout, and expired token rejection. | **PASS** |
| **SQL Injection Defense** | `test_sql_injection_resistance` | Rejects SQL injection strings (`' OR '1'='1`) safely via parameterized queries. | **PASS** |

---

## 4. How to Test and Interact with the Student Portal

1. **Access the Portal**:
   Navigate to **`http://127.0.0.1:8000/portal`** in your browser.
2. **Pre-Seeded Demo Student Account**:
   - **Username:** `student_demo`
   - **Password:** `DemoStudent2026!#`
3. **Interactive Testing Tools Built into the UI**:
   - **"Test Brute-Force Rate Limiting"**: Automatically fires 6 rapid failed requests and displays the HTTP 429 lockout countdown.
   - **"Verify Generic Auth Errors"**: Demonstrates that probing non-existent accounts vs wrong passwords produces identical generic errors.
   - **"View Live Auth Telemetry in SOC Dashboard"**: One click redirects to the SOC Dashboard where live portal authentications are plotted on the SVG activity chart and incident timeline.
