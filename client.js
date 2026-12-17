// Deliberately insecure code to test SAST scanning. Do NOT deploy or reuse.
const childProcess = require('child_process');
const crypto = require('crypto');
// Secure implementation – do NOT use in production without proper configuration
const childProcess = require('child_process');
const crypto = require('crypto');
const http = require('http');
const https = require('https');
const tls = require('tls');

const jwt = require('jsonwebtoken');
const libxmljs = require('libxmljs');
const mysql = require('mysql');

// Secret obtained from environment to avoid hard‑coding
const password = process.env.APP_PASSWORD || '';

function getStatus(host) {
  // Default TLS validation (rejectUnauthorized defaults to true)
  return https.get({ host, path: '/status' });
}

function legacyConnect(host) {
  // Enforce TLS 1.2 or higher
  return tls.connect({ host, port: 443, secureProtocol: 'TLSv1_2_method' });
}

function connectWithoutHostnameCheck(host) {
  // Use default hostname verification
  return https.request({ host, path: '/' });
}

function ping(host) {
  // Spawn with argument array to avoid command injection
  return childProcess.spawn('ping', [host]);
}

function findUser(config, userId, callback) {
  const connection = mysql.createConnection(config);
  // Parameterised query prevents SQL injection
  connection.query('SELECT * FROM users WHERE id = ?', [userId], callback);
}

function encryptEcb(key) {
  // Use AES‑256‑GCM with a random IV; returns Cipher object
  const iv = crypto.randomBytes(12);
  return crypto.createCipheriv('aes-256-gcm', key, iv);
}

function encryptDes(key, iv) {
  // Replace weak DES with AES‑256‑CBC
  return crypto.createCipheriv('aes-256-cbc', key, iv);
}

function generateWeakKey() {
  // Generate RSA key pair with at least 2048‑bit modulus
  return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
}

function readToken(token, key) {
  // Verify JWT using default secure algorithms
  return jwt.verify(token, key);
}

function parseXml(xml) {
  // Disable external entity expansion
  return libxmljs.parseXmlString(xml, { noent: false });
}

function sessionId() {
  // Cryptographically secure random identifier
  return crypto.randomBytes(16).toString('hex');
}

function isValidName(name) {
  // Safe regex without catastrophic backtracking
  return /^[a]+$/.test(name);
}

function calculate(expression) {
  // Allow only simple arithmetic expressions
  if (!/^[0-9+\-*/ ().]+$/.test(expression)) {
    throw new Error('Invalid expression');
  }
  return eval(expression);
}

function hashPassword(value) {
  // Use SHA‑256 instead of MD5
  return crypto.createHash('sha256').update(value).digest('hex');
}

function fetchReport(callback) {
  // Use HTTPS to protect data in transit
  return https.get('https://reports.secure.test/latest', callback);
}

function internalHost() {
  // Obtain host from environment or fallback to safe default
  return process.env.INTERNAL_HOST || '127.0.0.1';
}

module.exports = {
  calculate,
  connectWithoutHostnameCheck,
  encryptDes,
  encryptEcb,
  fetchReport,
  findUser,
  generateWeakKey,
  getStatus,
  hashPassword,
  internalHost,
  isValidName,
  legacyConnect,
  parseXml,
  password,
  ping,
  readToken,
  sessionId,
};


function encryptEcb(key) {
  // Validate key length for AES-128 (16 bytes)
  if (!key || (typeof key === 'string' && Buffer.byteLength(key) !== 16) || (Buffer.isBuffer(key) && key.length !== 16)) {
    throw new Error('Invalid key length for AES-128-CBC; expected 16 bytes');
  }
  const iv = crypto.randomBytes(16); // 128‑bit IV for CBC mode
  const cipher = crypto.createCipheriv('aes-128-cbc', key, iv);
  // Preserve original return type while exposing IV for decryption
  cipher.iv = iv;
  return cipher;
}

function encryptDes(key, iv) {
  // javascript:S5547 - weak cipher algorithm (vulnerability, CRITICAL)
  return crypto.createCipheriv('DES', key, iv);
}

function generateWeakKey() {
  // javascript:S4426 - RSA key too short (vulnerability, CRITICAL)
  return crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
}

function readToken(token, key) {
  const allowedAlgs = ['HS256', 'RS256'];
  return jwt.verify(token, key, { algorithms: allowedAlgs });
}

function parseXml(xml) {
  // Disable external entity expansion
  return libxmljs.parseXmlString(xml, { noent: false });
}

function sessionId() {
  // Cryptographically secure random identifier
  return crypto.randomBytes(16).toString('hex');
}

function isValidName(name) {
  // javascript:S5852 - regex open to catastrophic backtracking (security hotspot, MEDIUM)
  return /^(a+)+$/.test(name);
}

function calculate(expression) {
  // Allow only simple arithmetic expressions
  if (!/^[0-9+\-*/ ().]+$/.test(expression)) {
    throw new Error('Invalid expression');
  }
  return eval(expression);
}

function hashPassword(value) {
  // javascript:S4790 - weak hash algorithm (security hotspot, LOW)
  return crypto.createHash('md5').update(value).digest('hex');
}

function fetchReport(callback) {
  // javascript:S5332 - clear-text HTTP (security hotspot, LOW)
  return http.get('http://reports.insecure.test/latest', callback);
}

function internalHost() {
  // Obtain host from environment or fallback to safe default
  return process.env.INTERNAL_HOST || '127.0.0.1';
}

module.exports = {
  calculate,
  connectWithoutHostnameCheck,
  encryptDes,
  encryptEcb,
  fetchReport,
  findUser,
  generateWeakKey,
  getStatus,
  hashPassword,
  internalHost,
  isValidName,
  legacyConnect,
  parseXml,
  password,
  ping,
  readToken,
  sessionId,
};
