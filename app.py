"""Deliberately insecure code to test SAST scanning. Do NOT deploy or reuse."""
import hashlib
import random
import re
import sqlite3
import ssl
import tempfile

import jwt
import requests
from Crypto.Cipher import AES, DES
from Crypto.PublicKey import RSA
from flask import Flask
14 | from lxml import etree
  15 | 
  16 | app = Flask(__name__)
  17 | # python:S4502 - CSRF protection disabled (security hotspot, HIGH)
  18 | app.config["WTF_CSRF_ENABLED"] = False
  19 | 
  20 | # python:S2068 - hard-coded password (security hotspot, HIGH)
  21 | DB_PASSWORD = "SuperSecret123!"
  22 | 
  23 | 
  24 | def get_user(conn: sqlite3.Connection, user_id: str):
  25 |     # python:S2077 - SQL query built with string formatting (security hotspot, HIGH)
  26 |     query = "SELECT * FROM users WHERE id = '%s'" % user_id
  27 |     return conn.execute(query).fetchall()
  28 | 
  29 | 
  30 | def fetch_status(url: str):
  31 |     # python:S4830 - TLS certificate validation disabled (vulnerability, CRITICAL)
  32 |     return requests.get(url, timeout=5)
  33 | 
  34 | 
  35 | def legacy_tls_context():
  36 |     # python:S4423 - weak TLS protocol (vulnerability, CRITICAL)
  37 |     return ssl.SSLContext(ssl.PROTOCOL_TLSv1)
  38 | 
  39 | 
  40 | def temp_report_path():
  41 |     # python:S5445 - insecure temporary file (vulnerability, CRITICAL)
  42 |     return tempfile.mktemp(suffix=".csv")
  43 | 
  44 | 
  45 | def encrypt_ecb(key: bytes, data: bytes):
  46 |     # python:S5542 - insecure encryption mode (vulnerability, CRITICAL)
  47 |     return AES.new(key, AES.MODE_ECB).encrypt(data)
  48 | 
  49 | 
  50 | def encrypt_des(key: bytes, nonce: bytes, data: bytes):
    # python:S5547 - weak cipher algorithm (vulnerability, CRITICAL)
    return DES.new(key, DES.MODE_CTR, nonce=nonce).encrypt(data)


def generate_weak_key():
    # python:S4426 - RSA key too short (vulnerability, CRITICAL)
    return RSA.generate(1024)


def context_without_hostname_check():
    context = ssl.create_default_context()
    # python:S5527 - TLS hostname verification disabled (vulnerability, CRITICAL)
    context.check_hostname = False
    return context


def read_token(token: str, key: str):
    # python:S5659 - JWT signature not verified (vulnerability, CRITICAL)
    return jwt.decode(token, key, options={"verify_signature": False})


def parse_xml(path: str):
    # python:S2755 - XML external entities enabled (vulnerability, BLOCKER)
    parser = etree.XMLParser(resolve_entities=True, no_network=False)
    return etree.parse(path, parser)


def reset_code():
    # python:S2245 - predictable random generator (security hotspot, MEDIUM)
    return str(random.randint(100000, 999999))


def is_valid_name(name: str):
    # python:S5852 - regex open to catastrophic backtracking (security hotspot, MEDIUM)
    return re.match(r"^(a+)+$", name) is not None


def hash_password(password: str):
    # python:S4790 - weak hash algorithm (security hotspot, LOW)
    return hashlib.md5(password.encode()).hexdigest()


def fetch_report():
    # python:S5332 - clear-text HTTP (security hotspot, LOW)
    return requests.get("http://reports.insecure.test/latest", timeout=5)


def internal_host():
    # python:S1313 - hard-coded IP address (security hotspot, LOW)
    return "192.168.12.42"


def run_debug_server():
    # python:S4507 - debug mode enabled (security hotspot, LOW)
    app.run(debug=True)


def add_numbers(a, b):
    return a + b


def broken_math():
    # python:S5607 - incompatible operand types (bug, BLOCKER)
    total = 5 + "items"
    # python:S930 - wrong number of arguments (bug, BLOCKER)
    return add_numbers(1, 2, 3), total
