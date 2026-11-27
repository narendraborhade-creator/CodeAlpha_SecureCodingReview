#!/usr/bin/env python3
"""
TaskVault API — Intentionally Vulnerable Sample Application
Purpose: Educational target for CodeAlpha Task 3 (Secure Coding Review).
DO NOT DEPLOY IN PRODUCTION.
"""

import hashlib
import os
import pickle
import sqlite3
import subprocess

# VULN 1 (CWE-798): Hardcoded credentials and weak static secret key
APP_SECRET_KEY = "dev-secret-12345"
ADMIN_API_TOKEN = "sk_live_hardcoded_admin_token_998877"
DEBUG_MODE = True  # VULN 8 (CWE-489): Debug mode left enabled


def init_db(db_path: str = ":memory:") -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT)")
    conn.commit()
    return conn


def hash_password(password: str) -> str:
    # VULN 2 (CWE-328 / CWE-916): Unsalted MD5 hash
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def login_user(conn: sqlite3.Connection, username: str, password: str):
    pw_hash = hash_password(password)
    # VULN 3 (CWE-89): SQL Injection via string interpolation
    query = f"SELECT id, username FROM users WHERE username = '{username}' AND password_hash = '{pw_hash}'"
    return conn.execute(query).fetchone()


def ping_host(hostname: str) -> str:
    # VULN 4 (CWE-78): OS Command Injection via shell=True
    cmd = f"ping -c 1 {hostname}"
    proc = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    out, _err = proc.communicate(timeout=5)
    return out


def load_session_cookie(raw_bytes: bytes):
    # VULN 5 (CWE-502): Insecure deserialization with pickle.loads
    return pickle.loads(raw_bytes)


def read_user_report(base_dir: str, filename: str) -> str:
    # VULN 6 (CWE-22): Path traversal — unsanitized filename joined directly
    target_path = os.path.join(base_dir, filename)
    with open(target_path, "r", encoding="utf-8") as fh:
        return fh.read()


def calculate_discount(formula: str) -> float:
    # VULN 7 (CWE-94): Arbitrary code execution via eval()
    return float(eval(formula))


if __name__ == "__main__":
    print("TaskVault Vulnerable App loaded (for static security audit only).")
