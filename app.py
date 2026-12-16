"""Deliberately insecure code to test SAST scanning. Do NOT deploy or reuse."""
import sqlite3
import ssl
import tempfile

import jwt
import requests
from Crypto.Cipher import AES, DES
from Crypto.PublicKey import RSA
from flask import Flask
from lxml import etree

app = Flask(__name__)
# python:S4502 - CSRF protection disabled (security hotspot, HIGH)
app.config["WTF_CSRF_ENABLED"] = False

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


def encrypt_ecb(key: bytes, data: bytes):
    # python:S5542 - insecure encryption mode (vulnerability, CRITICAL)
    return AES.new(key, AES.MODE_ECB).encrypt(data)


def encrypt_des(key: bytes, nonce: bytes, data: bytes):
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


def add_numbers(a, b):
    return a + b


def broken_math():
    # python:S5607 - incompatible operand types (bug, BLOCKER)
    total = 5 + "items"
    # python:S930 - wrong number of arguments (bug, BLOCKER)
    return add_numbers(1, 2, 3), total
