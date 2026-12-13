// Sign SHA256SUMS.txt with the maintainer Ed25519 update key; the app embeds
// the public key (src/main/features/updates/update-signature.ts) and refuses
// a manual update package whose signed checksum does not verify.
// Usage: node tools/sign-release.js <SHA256SUMS.txt> [key.pem]
// Key path: $CYBER_MOUSE_UPDATE_KEY or the second argument. The private key
// never lives in the repo; in CI it comes from the CYBER_MOUSE_UPDATE_KEY
// secret (PEM text) via a temporary file.
const crypto = require('crypto')
const fs = require('fs')

const [sumsFile, keyFile] = process.argv.slice(2)
if (!sumsFile || !(keyFile || process.env.CYBER_MOUSE_UPDATE_KEY)) {
  console.error('usage: node tools/sign-release.js <SHA256SUMS.txt> [key.pem]')
  process.exit(2)
}
const pem = keyFile ? fs.readFileSync(keyFile, 'utf8') : process.env.CYBER_MOUSE_UPDATE_KEY
const sums = fs.readFileSync(sumsFile)
const signature = crypto.sign(null, sums, crypto.createPrivateKey(pem)).toString('base64')
fs.writeFileSync(sumsFile + '.sig', signature + '\n', { mode: 0o644 })
console.log('signed', sumsFile + '.sig')
