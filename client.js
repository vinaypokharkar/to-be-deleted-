// Deliberately insecure code to test SAST scanning. Do NOT deploy or reuse.
const childProcess = require('child_process');
const crypto = require('crypto');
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

module.exports = {
  connectWithoutHostnameCheck,
  encryptDes,
  encryptEcb,
  findUser,
  generateWeakKey,
  getStatus,
  legacyConnect,
  parseXml,
  password,
  ping,
  readToken,
};
