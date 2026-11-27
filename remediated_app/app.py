#!/usr/bin/env python3
"""
TaskVault API — Remediated / Hardened Application
Purpose: Post-remediation secure implementation for CodeAlpha Task 3 (Secure Coding Review).
"""

import ast
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import subprocess
from pathlib import Path
from typing import Any, Dict, Optional

# FIX 1 (CWE-798): Load secrets from environment variables (never hardcode)
APP_SECRET_KEY = os.environ.get("TASKVAULT_SECRET_KEY", "")
DEBUG_MODE = False  # FIX 8 (CWE-489): Debug disabled by default

HOSTNAME_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


def init_db(db_path: str = ":memory:") -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT)")
    conn.commit()
    return conn


def hash_password(password: str, salt: Optional[bytes] = None) -> str:
    # FIX 2 (CWE-328 / CWE-916): Salted memory-hard scrypt KDF
    salt_bytes = salt or secrets.token_bytes(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt_bytes, n=16384, r=8, p=1, dklen=32)
    return f"{salt_bytes.hex()}:{derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    salt_hex, expected_hex = stored_hash.split(":", 1)
    candidate = hash_password(password, salt=bytes.fromhex(salt_hex)).split(":", 1)[1]
    return hmac.compare_digest(candidate, expected_hex)


def login_user(conn: sqlite3.Connection, username: str, password: str):
    # FIX 3 (CWE-89): Parameterized SQL query prevents SQL Injection
    row = conn.execute(
        "SELECT id, username, password_hash FROM users WHERE username = ?",
        (username,),
    ).fetchone()
    if row and verify_password(password, row[2]):
        return (row[0], row[1])
    return None


def ping_host(hostname: str) -> str:
    # FIX 4 (CWE-78): Strict hostname/IP allowlist + argument list with shell=False
    is_valid_ip = False
    try:
        ipaddress.ip_address(hostname)
        is_valid_ip = True
    except ValueError:
        pass
    if not is_valid_ip and not HOSTNAME_RE.match(hostname):
        raise ValueError("Invalid hostname or IP address.")

    result = subprocess.run(
        ["ping", "-c", "1", hostname],
        shell=False,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    return result.stdout


def load_session_cookie(signed_payload: str, secret: str) -> Dict[str, Any]:
    # FIX 5 (CWE-502): HMAC-SHA256 verified JSON instead of unsafe pickle
    payload_str, sig_hex = signed_payload.rsplit(".", 1)
    expected = hmac.new(secret.encode("utf-8"), payload_str.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig_hex, expected):
        raise ValueError("Invalid session signature.")
    data = json.loads(payload_str)
    if not isinstance(data, dict):
        raise ValueError("Invalid session structure.")
    return data


def read_user_report(base_dir: str, filename: str) -> str:
    # FIX 6 (CWE-22): Canonicalize paths and enforce strict directory containment
    base = Path(base_dir).resolve()
    target = (base / Path(filename).name).resolve()
    if base not in target.parents:
        raise ValueError("Path traversal attempt blocked.")
    return target.read_text(encoding="utf-8")


def calculate_discount(literal_value: str) -> float:
    # FIX 7 (CWE-94): Safe literal parsing instead of arbitrary eval()
    val = ast.literal_eval(literal_value)
    if not isinstance(val, (int, float)):
        raise ValueError("Discount must be a numeric literal.")
    return float(val)


if __name__ == "__main__":
    print("TaskVault Remediated App loaded (0 SAST findings expected).")
