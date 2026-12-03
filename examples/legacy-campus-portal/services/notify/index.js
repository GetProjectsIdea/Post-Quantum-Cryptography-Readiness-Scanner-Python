// Push-notification service for exam results (demo code)
const crypto = require('crypto');

const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const ecdh = crypto.createECDH('prime256v1');

function fingerprint(text) {
  return crypto.createHash('md5').update(text).digest('hex');
}

module.exports = { publicKey, privateKey, ecdh, fingerprint };
