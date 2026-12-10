// Deliberately insecure code to test SAST scanning. Do NOT deploy or reuse.
const https = require('https');
const tls = require('tls');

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

module.exports = { getStatus, legacyConnect, password };
