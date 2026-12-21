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
  if (!/^[0-9+\-*/ ().]+$/.test(expression)) {
    throw new Error('Invalid expression');
  }
  const tokens = expression.match(/[\d.]+|[+\-*/()]/g);
  if (!tokens) throw new Error('Invalid expression');
  const outputQueue = [];
  const operatorStack = [];
  const precedence = { '+': 1, '-': 1, '*': 2, '/': 2 };
  const associativity = { '+': 'L', '-': 'L', '*': 'L', '/': 'L' };
  for (const token of tokens) {
    if (!isNaN(token)) {
      outputQueue.push(parseFloat(token));
    } else if (token in precedence) {
      while (operatorStack.length) {
        const o2 = operatorStack[operatorStack.length - 1];
        if (o2 in precedence && ((associativity[token] === 'L' && precedence[token] <= precedence[o2]) || (associativity[token] === 'R' && precedence[token] < precedence[o2]))) {
          outputQueue.push(operatorStack.pop());
        } else break;
      }
      operatorStack.push(token);
    } else if (token === '(') {
      operatorStack.push(token);
    } else if (token === ')') {
      while (operatorStack.length && operatorStack[operatorStack.length - 1] !== '(') {
        outputQueue.push(operatorStack.pop());
      }
      if (!operatorStack.length) throw new Error('Mismatched parentheses');
      operatorStack.pop();
    }
  }
  while (operatorStack.length) {
    const op = operatorStack.pop();
    if (op === '(' || op === ')') throw new Error('Mismatched parentheses');
    outputQueue.push(op);
  }
  const stack = [];
  for (const token of outputQueue) {
    if (typeof token === 'number') {
      stack.push(token);
    } else {
      const b = stack.pop();
      const a = stack.pop();
      let result;
      switch (token) {
        case '+': result = a + b; break;
        case '-': result = a - b; break;
        case '*': result = a * b; break;
        case '/': result = a / b; break;
        default: throw new Error('Unsupported operator');
      }
      stack.push(result);
    }
  }
  if (stack.length !== 1) throw new Error('Invalid expression');
  return stack[0];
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

function generateWeakKey(){return crypto.generateKeyPairSync('rsa',{modulusLength:2048});}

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
  return /^a+$/.test(name);
}

function calculate(expression) {
  if (!/^[0-9+\-*/ ().]+$/.test(expression)) {
    throw new Error('Invalid expression');
  }
  const tokens = expression.match(/[\d.]+|[+\-*/()]/g);
  if (!tokens) throw new Error('Invalid expression');
  const outputQueue = [];
  const operatorStack = [];
  const precedence = { '+': 1, '-': 1, '*': 2, '/': 2 };
  const associativity = { '+': 'L', '-': 'L', '*': 'L', '/': 'L' };
  for (const token of tokens) {
    if (!isNaN(token)) {
      outputQueue.push(parseFloat(token));
    } else if (token in precedence) {
      while (operatorStack.length) {
        const o2 = operatorStack[operatorStack.length - 1];
        if (o2 in precedence && ((associativity[token] === 'L' && precedence[token] <= precedence[o2]) || (associativity[token] === 'R' && precedence[token] < precedence[o2]))) {
          outputQueue.push(operatorStack.pop());
        } else break;
      }
      operatorStack.push(token);
    } else if (token === '(') {
      operatorStack.push(token);
    } else if (token === ')') {
      while (operatorStack.length && operatorStack[operatorStack.length - 1] !== '(') {
        outputQueue.push(operatorStack.pop());
      }
      if (!operatorStack.length) throw new Error('Mismatched parentheses');
      operatorStack.pop();
    }
  }
  while (operatorStack.length) {
    const op = operatorStack.pop();
    if (op === '(' || op === ')') throw new Error('Mismatched parentheses');
    outputQueue.push(op);
  }
  const stack = [];
  for (const token of outputQueue) {
    if (typeof token === 'number') {
      stack.push(token);
    } else {
      const b = stack.pop();
      const a = stack.pop();
      let result;
      switch (token) {
        case '+': result = a + b; break;
        case '-': result = a - b; break;
        case '*': result = a * b; break;
        case '/': result = a / b; break;
        default: throw new Error('Unsupported operator');
      }
      stack.push(result);
    }
  }
  if (stack.length !== 1) throw new Error('Invalid expression');
  return stack[0];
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
