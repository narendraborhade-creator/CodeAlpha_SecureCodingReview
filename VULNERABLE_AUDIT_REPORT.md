# Secure Coding Review — SAST Audit Report

- **Target Audited:** `artifacts/file_generation/ttl=63d/intermediate/CodeAlpha_Tasks/CodeAlpha_SecureCodingReview/vulnerable_app/app.py`
- **Date:** 2026-11-27 06:23:54
- **Total Findings:** 9 (Critical: 4, High: 4, Medium: 1, Low: 0)

## Findings Summary

| Rule | Severity | CWE | OWASP Top 10 | Line | Vulnerability |
|---|---|---|---|---:|---|
| `SAST-003` | **CRITICAL** | CWE-89 | A03:2021 Injection | 36 | SQL Injection via f-string Query Variable |
| `SAST-004` | **CRITICAL** | CWE-78 | A03:2021 Injection | 42 | OS Command Injection Risk (subprocess.Popen with shell=True) |
| `SAST-005` | **CRITICAL** | CWE-502 | A08:2021 Software and Data Integrity Failures | 49 | Insecure Deserialization (pickle.loads) |
| `SAST-007` | **CRITICAL** | CWE-94 | A03:2021 Injection | 61 | Arbitrary Code Execution via eval() |
| `SAST-001` | **HIGH** | CWE-798 | A07:2021 Identification and Authentication Failures | 15 | Hardcoded Secret in Variable 'APP_SECRET_KEY' |
| `SAST-001` | **HIGH** | CWE-798 | A07:2021 Identification and Authentication Failures | 16 | Hardcoded Secret in Variable 'ADMIN_API_TOKEN' |
| `SAST-002` | **HIGH** | CWE-328 | A02:2021 Cryptographic Failures | 29 | Weak Cryptographic Hash (hashlib.md5) |
| `SAST-006` | **HIGH** | CWE-22 | A01:2021 Broken Access Control | 54 | Potential Path Traversal in File Open |
| `SAST-008` | **MEDIUM** | CWE-489 | A05:2021 Security Misconfiguration | 17 | Debug Mode Enabled in Source Code |

## Detailed Findings & Remediation
### [CRITICAL] SAST-003: SQL Injection via f-string Query Variable
- **Location:** `artifacts/file_generation/ttl=63d/intermediate/CodeAlpha_Tasks/CodeAlpha_SecureCodingReview/vulnerable_app/app.py:36`
- **Classification:** CWE-89 | A03:2021 Injection
- **Vulnerable Code:** `return conn.execute(query).fetchone()`
- **Remediation:** Replace interpolated SQL strings with parameterized placeholders (?, %s) and bound tuples.

### [CRITICAL] SAST-004: OS Command Injection Risk (subprocess.Popen with shell=True)
- **Location:** `artifacts/file_generation/ttl=63d/intermediate/CodeAlpha_Tasks/CodeAlpha_SecureCodingReview/vulnerable_app/app.py:42`
- **Classification:** CWE-78 | A03:2021 Injection
- **Vulnerable Code:** `proc = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)`
- **Remediation:** Pass command arguments as a list with shell=False and strictly validate inputs against an allowlist.

### [CRITICAL] SAST-005: Insecure Deserialization (pickle.loads)
- **Location:** `artifacts/file_generation/ttl=63d/intermediate/CodeAlpha_Tasks/CodeAlpha_SecureCodingReview/vulnerable_app/app.py:49`
- **Classification:** CWE-502 | A08:2021 Software and Data Integrity Failures
- **Vulnerable Code:** `return pickle.loads(raw_bytes)`
- **Remediation:** Never unpickle untrusted data. Use JSON paired with HMAC-SHA256 signature verification.

### [CRITICAL] SAST-007: Arbitrary Code Execution via eval()
- **Location:** `artifacts/file_generation/ttl=63d/intermediate/CodeAlpha_Tasks/CodeAlpha_SecureCodingReview/vulnerable_app/app.py:61`
- **Classification:** CWE-94 | A03:2021 Injection
- **Vulnerable Code:** `return float(eval(formula))`
- **Remediation:** Remove eval()/exec(). Use ast.literal_eval() for safe literal parsing or a strict expression parser.

### [HIGH] SAST-001: Hardcoded Secret in Variable 'APP_SECRET_KEY'
- **Location:** `artifacts/file_generation/ttl=63d/intermediate/CodeAlpha_Tasks/CodeAlpha_SecureCodingReview/vulnerable_app/app.py:15`
- **Classification:** CWE-798 | A07:2021 Identification and Authentication Failures
- **Vulnerable Code:** `APP_SECRET_KEY = "dev-secret-12345"`
- **Remediation:** Load secrets from environment variables or a secret manager (e.g., os.environ.get()).

### [HIGH] SAST-001: Hardcoded Secret in Variable 'ADMIN_API_TOKEN'
- **Location:** `artifacts/file_generation/ttl=63d/intermediate/CodeAlpha_Tasks/CodeAlpha_SecureCodingReview/vulnerable_app/app.py:16`
- **Classification:** CWE-798 | A07:2021 Identification and Authentication Failures
- **Vulnerable Code:** `ADMIN_API_TOKEN = "sk_live_hardcoded_admin_token_998877"`
- **Remediation:** Load secrets from environment variables or a secret manager (e.g., os.environ.get()).

### [HIGH] SAST-002: Weak Cryptographic Hash (hashlib.md5)
- **Location:** `artifacts/file_generation/ttl=63d/intermediate/CodeAlpha_Tasks/CodeAlpha_SecureCodingReview/vulnerable_app/app.py:29`
- **Classification:** CWE-328 | A02:2021 Cryptographic Failures
- **Vulnerable Code:** `return hashlib.md5(password.encode("utf-8")).hexdigest()`
- **Remediation:** Use a salted memory-hard KDF (hashlib.scrypt, Argon2id, or bcrypt) for passwords, or SHA-256+ for integrity.

### [HIGH] SAST-006: Potential Path Traversal in File Open
- **Location:** `artifacts/file_generation/ttl=63d/intermediate/CodeAlpha_Tasks/CodeAlpha_SecureCodingReview/vulnerable_app/app.py:54`
- **Classification:** CWE-22 | A01:2021 Broken Access Control
- **Vulnerable Code:** `target_path = os.path.join(base_dir, filename)`
- **Remediation:** Canonicalize paths with Path.resolve(), strip directory components, and verify containment within base_dir.

### [MEDIUM] SAST-008: Debug Mode Enabled in Source Code
- **Location:** `artifacts/file_generation/ttl=63d/intermediate/CodeAlpha_Tasks/CodeAlpha_SecureCodingReview/vulnerable_app/app.py:17`
- **Classification:** CWE-489 | A05:2021 Security Misconfiguration
- **Vulnerable Code:** `DEBUG_MODE = True  # VULN 8 (CWE-489): Debug mode left enabled`
- **Remediation:** Set DEBUG_MODE = False by default and control debug flags strictly via non-production env vars.

