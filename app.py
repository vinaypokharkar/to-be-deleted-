"""Deliberately insecure code to test SAST scanning. Do NOT deploy or reuse."""
import sqlite3
import ssl
import tempfile

import requests

# python:S2068 - hard-coded password (security hotspot, HIGH)
DB_PASSWORD = "SuperSecret123!"


def get_user(conn: sqlite3.Connection, user_id: str):
    # python:S2077 - SQL query built with string formatting (security hotspot, HIGH)
    query = "SELECT * FROM users WHERE id = '%s'" % user_id
    return conn.execute(query).fetchall()


def fetch_status(url: str):
    # python:S4830 - TLS certificate validation disabled (vulnerability, CRITICAL)
    return requests.get(url, verify=False, timeout=5)


def legacy_tls_context():
    # python:S4423 - weak TLS protocol (vulnerability, CRITICAL)
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1)


def temp_report_path():
    # python:S5445 - insecure temporary file (vulnerability, CRITICAL)
    return tempfile.mktemp(suffix=".csv")


def add_numbers(a, b):
    return a + b


def broken_math():
    # python:S5607 - incompatible operand types (bug, BLOCKER)
    total = 5 + "items"
    # python:S930 - wrong number of arguments (bug, BLOCKER)
    return add_numbers(1, 2, 3), total
