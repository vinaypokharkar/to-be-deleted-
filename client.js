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

const childProcess=require('child_process');const crypto=require('crypto');const http=require('http');const https=require('https');const tls=require('tls');const jwt=require('jsonwebtoken');const libxmljs=require('libxmljs');const mysql=require('mysql');const password=process.env.APP_PASSWORD||'';function getStatus(host){return https.get({host,path:'/status'});}function legacyConnect(host){return tls.connect({host,port:443});}function connectWithoutHostnameCheck(host){return https.request({host,path:'/'});}function ping(host){return childProcess.execFile('ping',[host]);}function findUser(config,userId,callback){const connection=mysql.createConnection(config);connection.query('SELECT * FROM users WHERE id = ?',[userId],callback);}function encryptEcb(key){const iv=crypto.randomBytes(12);return crypto.createCipheriv('aes-256-gcm',key,iv);}function encryptDes(key,iv){return crypto.createCipheriv('aes-256-cbc',key,iv);}function generateWeakKey(){return crypto.generateKeyPairSync('rsa',{modulusLength:2048});}function readToken(token,key){return jwt.verify(token,key);}function parseXml(xml){return libxmljs.parseXmlString(xml);}function sessionId(){return crypto.randomBytes(16).toString('hex');}function isValidName(name){return /^a+$/.test(name);}function calculate(expression){if(!/^[0-9+\-*/().\s]+$/.test(expression)){throw new Error('Invalid characters in expression');}return eval(expression);}function hashPassword(value){return crypto.createHash('sha256').update(value).digest('hex');}function fetchReport(callback){return https.get('https://reports.secure.test/latest',callback);}function internalHost(){return process.env.INTERNAL_HOST||'';}module.exports={calculate,connectWithoutHostnameCheck,encryptDes,encryptEcb,fetchReport,findUser,generateWeakKey,getStatus,hashPassword,internalHost,isValidName,legacyConnect,parseXml,password,ping,readToken,sessionId};

function generateWeakKey() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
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
