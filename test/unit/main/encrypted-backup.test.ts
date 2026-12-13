// Encrypted backup: round-trip, wrong passphrase, tampering, short passphrase.
import { describe, it } from 'vitest'
import assert from 'node:assert/strict'
import { decryptBackup, encryptBackup } from '../../../src/main/features/config-transfer/encrypted-backup'

describe('encrypted backup', () => {
  it('round-trips and hides secrets', () => {
    const payload = { servers: [{ host: 'example.com', pass: 'secret-value' }] }
    const text = encryptBackup(payload, 'correct horse battery')
    assert(!text.includes('secret-value'))
    assert.deepStrictEqual(decryptBackup(text, 'correct horse battery'), payload)
  })
  it('rejects a wrong passphrase and tampering', () => {
    const text = encryptBackup({ a: 1 }, 'correct horse battery')
    assert.throws(() => decryptBackup(text, 'wrong passphrase'), /Wrong backup passphrase/)
    const parsed = JSON.parse(text) as { cipher: { data: string } }
    parsed.cipher.data = Buffer.from('tampered').toString('base64')
    assert.throws(() => decryptBackup(JSON.stringify(parsed), 'correct horse battery'), /Wrong backup passphrase/)
  })
  it('rejects a short passphrase and foreign files', () => {
    assert.throws(() => encryptBackup({}, 'short'), /at least 8/)
    assert.throws(() => decryptBackup('{}', 'whatever-pass'), /Not an encrypted/)
  })
})
