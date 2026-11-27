# CodeAlpha_SecureCodingReview

**CodeAlpha Cyber Security Internship — Task 3: Secure Coding Review**  
**Intern:** Narendra Vijay Borhade (`CA/DF1/437829`)

## Overview

This repository demonstrates an end-to-end **Secure Coding Review** in Python combining automated static analysis (`sast_auditor.py`) and manual code inspection on a sample web backend (`TaskVault API`), followed by full remediation verification.

## Repository Contents

- `vulnerable_app/app.py` — Intentionally vulnerable Python application containing 8 OWASP Top 10 / CWE flaws.
- `remediated_app/app.py` — Hardened version fixing all 8 vulnerabilities with zero SAST findings.
- `sast_auditor.py` — Custom Python AST Static Application Security Testing (SAST) scanner mapping issues to CWE & OWASP Top 10 (2021).
- `VULNERABLE_AUDIT_REPORT.md` — Generated SAST report for `vulnerable_app/app.py`.
- `REMEDIATED_AUDIT_REPORT.md` — Generated verification report for `remediated_app/app.py` (0 findings).

## Vulnerabilities Identified & Remediated

| # | Vulnerability | CWE | OWASP Top 10 | Remediation Applied |
|---:|---|---|---|---|
| 1 | Hardcoded Secrets | CWE-798 | A07:2021 | Environment variables (`os.environ.get`) |
| 2 | Unsalted MD5 Password Hashing | CWE-328 | A02:2021 | Salted `hashlib.scrypt` + `hmac.compare_digest` |
| 3 | SQL Injection (f-string) | CWE-89 | A03:2021 | Parameterized SQLite queries (`?`) |
| 4 | OS Command Injection (`shell=True`) | CWE-78 | A03:2021 | Input allowlist + `subprocess.run([...], shell=False)` |
| 5 | Unsafe Deserialization (`pickle.loads`) | CWE-502 | A08:2021 | HMAC-SHA256 signed JSON tokens |
| 6 | Path Traversal (`os.path.join`) | CWE-22 | A01:2021 | `Path.resolve()` + parent directory containment check |
| 7 | Code Injection (`eval()`) | CWE-94 | A03:2021 | `ast.literal_eval()` with type validation |
| 8 | Debug Mode Enabled | CWE-489 | A05:2021 | Disabled `DEBUG_MODE = False` by default |

## Quick Start

```bash
# Audit the vulnerable app (detects all 8 flaws)
python3 sast_auditor.py vulnerable_app/app.py --export-md VULNERABLE_AUDIT_REPORT.md --export-json vulnerable_findings.json

# Verify the remediated app (0 findings)
python3 sast_auditor.py remediated_app/app.py --export-md REMEDIATED_AUDIT_REPORT.md
```
