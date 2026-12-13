// Encrypted backup: age round-trip, padding, wrong passphrase, tampering,
// short passphrase, legacy AES import, hostile KDF cap.
import { describe, it } from 'vitest'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import {
  ageScryptLogN,
  decryptBackup,
  encryptBackup,
} from '../../../src/main/features/config-transfer/encrypted-backup'

const PASS = 'correct horse battery staple'

function legacyBackup(payload: unknown, passphrase: string): string {
  const salt = crypto.randomBytes(16)
  const iv = crypto.randomBytes(12)
  const kdf = { name: 'scrypt', salt: salt.toString('base64'), N: 32768, r: 8, p: 1 }
  const key = crypto.scryptSync(passphrase, salt, 32, { N: kdf.N, r: kdf.r, p: kdf.p, maxmem: 128 * 1024 * 1024 })
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv)
  const data = Buffer.concat([cipher.update(JSON.stringify(payload), 'utf8'), cipher.final()])
  return JSON.stringify({
    format: 'cyber-mouse-encrypted-backup',
    version: 1,
    created: new Date().toISOString(),
    kdf,
    cipher: {
      name: 'aes-256-gcm',
      iv: iv.toString('base64'),
      tag: cipher.getAuthTag().toString('base64'),
      data: data.toString('base64'),
    },
  })
}

describe('encrypted backup (age)', { timeout: 60000 }, () => {
  it('round-trips as a standard age file and hides secrets', async () => {
    const payload = { servers: [{ host: 'example.com', pass: 'secret-value' }] }
    const bytes = await encryptBackup(payload, PASS)
    assert(Buffer.from(bytes).toString('latin1', 0, 64).startsWith('age-encryption.org/'))
    assert.equal(ageScryptLogN(bytes), 18)
    assert(!Buffer.from(bytes).includes('secret-value'))
    assert.deepStrictEqual(await decryptBackup(bytes, PASS), payload)
  })
  it('pads small payloads to a size bucket', async () => {
    const small = await encryptBackup({ a: 1 }, PASS)
    const bigger = await encryptBackup(
      { servers: Array.from({ length: 20 }, (_, i) => ({ host: `h${i}.example` })) },
      PASS,
    )
    assert(small.length > 16 * 1024)
    assert(Math.abs(small.length - bigger.length) < 1024)
  })
  it('rejects a wrong passphrase and tampering', async () => {
    const bytes = await encryptBackup({ a: 1 }, PASS)
    await assert.rejects(decryptBackup(bytes, 'wrong passphrase wrong'), /Wrong backup passphrase/)
    const tampered = Buffer.from(bytes)
    tampered[tampered.length - 5] ^= 0xff
    await assert.rejects(decryptBackup(tampered, PASS), /Wrong backup passphrase/)
  })
  it('rejects a short passphrase and foreign files', async () => {
    await assert.rejects(encryptBackup({}, 'short'), /at least 20/)
    await assert.rejects(decryptBackup('{}', 'whatever-pass'), /Not an encrypted/)
    await assert.rejects(decryptBackup('hello', PASS), /Not an encrypted/)
  })
  it('still imports legacy AES backups', async () => {
    const payload = { servers: [{ host: 'legacy.example' }] }
    assert.deepStrictEqual(await decryptBackup(legacyBackup(payload, PASS), PASS), payload)
    await assert.rejects(decryptBackup(legacyBackup(payload, PASS), 'wrong passphrase wrong'), /Wrong backup/)
  })
  it('refuses a hostile scrypt work factor before decrypting', async () => {
    const bytes = Buffer.from(await encryptBackup({ a: 1 }, PASS))
    const header = bytes.toString('latin1').replace(/-> scrypt (\S+) 18/, '-> scrypt $1 30')
    await assert.rejects(decryptBackup(Buffer.from(header, 'latin1'), PASS), /work factor too high/)
  })
})
