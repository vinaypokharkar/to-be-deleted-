// Weak and strong cryptography for the CBOM scan. Not meant to run.
const crypto = require('crypto')

const key = crypto.randomBytes(32)
const iv = crypto.randomBytes(16)

const aes = crypto.createCipheriv('aes-256-cbc', key, iv)
const tripleDes = crypto.createCipheriv('des-ede3-cbc', key.subarray(0, 24), iv.subarray(0, 8))
const md5 = crypto.createHash('md5').update('data').digest('hex')
const sha1 = crypto.createHash('sha1').update('data').digest('hex')
const sha256 = crypto.createHash('sha256').update('data').digest('hex')
const pair = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 })

module.exports = { aes, tripleDes, md5, sha1, sha256, pair }
