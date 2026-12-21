"""Deliberately insecure code to test SAST scanning. Do NOT deploy or reuse."""
import hashlib
import os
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
from flask_wtf import CSRFProtect
from lxml import etree

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY")
app.config["WTF_CSRF_ENABLED"] = True\nssl._create_default_https_context = ssl.create_default_context
csrf = CSRFProtect(app)

DB_PASSWORD = os.getenv("DB_PASSWORD")

def get_user(conn: sqlite3.Connection, user_id: str):
    query = "SELECT * FROM users WHERE id = '%s'" % user_id
    def encrypt_ecb(key: bytes, data: bytes):
    if len(key) not in (16, 24, 32):
        key = hashlib.sha256(key).digest()
    from Crypto.Random import get_random_bytes
    from Crypto.Util.Padding import pad
    iv = get_random_bytes(AES.block_size)
    cipher = AES.new(key, AES.MODE_CBC, iv=iv)
    padded = pad(data, AES.block_size)
    ciphertext = cipher.encrypt(padded)
    return iv + ciphertext

def encrypt_des(key: bytes, nonce: bytes, data: bytes):
    if len(key) not in (16, 24, 32):
        key = hashlib.sha256(key).digest()
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return ciphertext + tag

def generate_weak_key():
    key_size = int(os.getenv("RSA_KEY_SIZE", "2048"))
    if key_size < 2048:
        key_size = 2048
    return RSA.generate(key_size)

def read_token(token: str, key: str):
    return jwt.decode(token, key, algorithms=["HS256"])


def parse_xml(path: str):
    parser = etree.XMLParser(resolve_entities=False, no_network=True)
    return etree.parse(path, parser)


def reset_code():
    # python:S2245 - predictable random generator (security hotspot, MEDIUM)
    return str(random.randint(100000, 999999))


def is_valid_name(name: str):
    return re.fullmatch(r"a+", name) is not None


def hash_password(password: str):
    # python:S4790 - weak hash algorithm (security hotspot, LOW)
    return hashlib.md5(password.encode()).hexdigest()


def fetch_report():
    # python:S5332 - clear-text HTTP (security hotspot, LOW)
    return requests.get("http://reports.insecure.test/latest", timeout=5)


def internal_host():
    ip = os.getenv("INTERNAL_HOST_IP")
    if not ip:
        raise RuntimeError("INTERNAL_HOST_IP not configured")
    if not re.fullmatch(r"(?:\\d{1,3}\\.){3}\\d{1,3}", ip):
        raise ValueError("Invalid IP address format")
    return ip


def run_debug_server():
    # python:S4507 - debug mode enabled (security hotspot, LOW)
    app.run(debug=True)


def add_numbers(a, b):
    return a + b


def broken_math():
    total = str(5) + " items"
    sum_three = add_numbers(add_numbers(1, 2), 3)
    return sum_three, total
