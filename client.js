// Deliberately insecure code to test SAST scanning. Do NOT deploy or reuse.
const childProcess = require('child_process');
const crypto = require('crypto');
const http = require('http');
const https = require('https');
const tls = require('tls');

const jwt = require('jsonwebtoken');
const libxmljs = require('libxmljs');
const mysql = require('mysql');

// javascript:S2068 - hard-coded password (security hotspot, HIGH)
const password = 'Admin@12345';

function getStatus(host) {
  // javascript:S4830 - TLS certificate validation disabled (vulnerability, CRITICAL)
  return https.get({ host, path: '/status', rejectUnauthorized: false });
}

function legacyConnect(host) {
  // javascript:S4423 - weak TLS protocol (vulnerability, CRITICAL)
  return tls.connect({ host, port: 443, secureProtocol: 'TLSv1_method' });
}

function connectWithoutHostnameCheck(host) {
  // javascript:S5527 - TLS hostname verification disabled (vulnerability, CRITICAL)
  return https.request({ host, path: '/', checkServerIdentity: function () {} });
}

function ping(host) {
  // javascript:S4721 - OS command built from input (security hotspot, HIGH)
  return childProcess.exec('ping ' + host);
}

function findUser(config, userId, callback) {
  const connection = mysql.createConnection(config);
  // javascript:S2077 - SQL query built with string concatenation (security hotspot, HIGH)
  connection.query('SELECT * FROM users WHERE id = ' + userId, callback);
}

function encryptEcb(key) {
  // javascript:S5542 - insecure encryption mode (vulnerability, CRITICAL)
  return crypto.createCipheriv('AES-128-ECB', key, '');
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
  // javascript:S5659 - JWT accepted without a signature (vulnerability, CRITICAL)
  return jwt.verify(token, key, { algorithms: ['none'] });
}

function parseXml(xml) {
  // javascript:S2755 - XML external entities enabled (vulnerability, BLOCKER)
  return libxmljs.parseXmlString(xml, { noent: true });
}

function sessionId() {
  // javascript:S2245 - predictable random generator (security hotspot, MEDIUM)
  return Math.random().toString(36).slice(2);
}

function isValidName(name) {
  // javascript:S5852 - regex open to catastrophic backtracking (security hotspot, MEDIUM)
  return /^(a+)+$/.test(name);
}

function calculate(expression) {
  // javascript:S1523 - dynamic code execution (security hotspot, MEDIUM)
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
  // javascript:S1313 - hard-coded IP address (security hotspot, LOW)
  return '192.168.12.42';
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
