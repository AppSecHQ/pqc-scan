const crypto = require('crypto');
const jwt = require('jsonwebtoken');

function handshake() {
  const ecdh = crypto.createECDH('prime256v1');
  return ecdh.generateKeys();
}

function issueToken(claims, privateKey) {
  return jwt.sign(claims, privateKey, { algorithm: 'RS256', expiresIn: '15m' });
}

function newKeyPair() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
}

function legacyChecksum(data) {
  return crypto.createHash('md5').update(data).digest('hex');
}

module.exports = { handshake, issueToken, newKeyPair, legacyChecksum };
