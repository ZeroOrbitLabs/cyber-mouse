// macOS secrets: hybrid X25519 + ML-KEM-768 envelope, private identity in a
// mode-600 file, no Keychain prompt; legacy safeStorage and v2.5.18 cm1:
// blobs decrypt and migrate to the hybrid cm2: format.
import { describe, expect, it, vi } from 'vitest'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import crypto from 'node:crypto'

vi.mock('electron', () => ({
  safeStorage: {
    isEncryptionAvailable: () => true,
    encryptString: (value: string) => Buffer.from('enc:' + value),
    decryptString: (value: Buffer) => value.toString().replace(/^enc:/, ''),
  },
}))

const { initSecrets, encryptSecret, decryptSecret, isLegacySecret } = await import('../../../src/main/core/secrets')

describe('macOS local secret store', () => {
  it('round-trips hybrid without safeStorage and keeps the identity file mode 600', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cyber-mouse-secrets-'))
    try {
      initSecrets(dir, 'darwin')
      const blob = encryptSecret('hunter2', 'unavailable')
      expect(blob.startsWith('cm2:')).toBe(true)
      expect(blob).not.toContain('hunter2')
      expect(decryptSecret(blob)).toBe('hunter2')
      expect(fs.statSync(path.join(dir, 'secret-identity.json')).mode & 0o777).toBe(0o600)
      // a fresh init (next launch) reads the same identity file, no prompt
      initSecrets(dir, 'darwin')
      expect(decryptSecret(blob)).toBe('hunter2')
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('decrypts a legacy Keychain blob and re-encrypts it locally', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cyber-mouse-secrets-'))
    try {
      initSecrets(dir, 'darwin')
      const legacy = Buffer.from('enc:old-pass').toString('base64')
      expect(isLegacySecret(legacy)).toBe(true)
      expect(decryptSecret(legacy)).toBe('old-pass')
      const migrated = encryptSecret('old-pass', 'unavailable', 'server:x:pass')
      expect(migrated.startsWith('cm3:')).toBe(true)
      expect(isLegacySecret(migrated)).toBe(false)
      expect(decryptSecret(migrated, 'server:x:pass')).toBe('old-pass')
      // context-bound: the same blob in another record does not decrypt
      expect(() => decryptSecret(migrated, 'server:y:pass')).toThrow()
      expect(() => decryptSecret(migrated)).toThrow()
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('v2.5.18 cm1 migration', () => {
  it('decrypts a cm1 blob with the old key file and migrates to context-bound cm3', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cyber-mouse-secrets-'))
    try {
      const key = crypto.randomBytes(32)
      fs.writeFileSync(path.join(dir, 'secret-key'), key, { mode: 0o600 })
      const iv = crypto.randomBytes(12)
      const cipher = crypto.createCipheriv('aes-256-gcm', key, iv)
      const data = Buffer.concat([cipher.update('cm1-pass', 'utf8'), cipher.final()])
      const cm1 = 'cm1:' + Buffer.concat([iv, cipher.getAuthTag(), data]).toString('base64')
      initSecrets(dir, 'darwin')
      expect(isLegacySecret(cm1)).toBe(true)
      expect(decryptSecret(cm1)).toBe('cm1-pass')
      const migrated = encryptSecret('cm1-pass', 'unavailable', 'server:x:pass')
      expect(migrated.startsWith('cm3:')).toBe(true)
      expect(isLegacySecret(migrated)).toBe(false)
      initSecrets(dir, 'darwin')
      expect(decryptSecret(migrated, 'server:x:pass')).toBe('cm1-pass')
      // the old key file is kept: unmigrated cm1 blobs elsewhere still read
      expect(decryptSecret(cm1)).toBe('cm1-pass')
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('hybrid envelope hardening', () => {
  it('rejects a tampered cm2 blob', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cyber-mouse-secrets-'))
    try {
      initSecrets(dir, 'darwin')
      const blob = encryptSecret('tamper-me', 'unavailable')
      const raw = Buffer.from(blob.slice(4), 'base64')
      raw[raw.length - 1] ^= 1
      initSecrets(dir, 'darwin')
      expect(() => decryptSecret('cm2:' + raw.toString('base64'))).toThrow()
      expect(() => decryptSecret('cm2:' + raw.subarray(0, 100).toString('base64'))).toThrow()
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('decrypting cm2 with a missing identity throws and creates no file', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cyber-mouse-secrets-'))
    try {
      initSecrets(dir, 'darwin')
      const blob = encryptSecret('orphan', 'unavailable')
      fs.rmSync(path.join(dir, 'secret-identity.json'))
      initSecrets(dir, 'darwin')
      expect(() => decryptSecret(blob)).toThrow()
      expect(fs.existsSync(path.join(dir, 'secret-identity.json'))).toBe(false)
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('identity file handling', () => {
  it('tightens a widened identity mode and refuses a corrupt identity', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cyber-mouse-secrets-'))
    try {
      initSecrets(dir, 'darwin')
      const blob = encryptSecret('mode-me', 'unavailable')
      const file = path.join(dir, 'secret-identity.json')
      fs.chmodSync(file, 0o644)
      initSecrets(dir, 'darwin')
      expect(decryptSecret(blob)).toBe('mode-me')
      expect(fs.statSync(file).mode & 0o777).toBe(0o600)
      fs.writeFileSync(file, '{not json')
      initSecrets(dir, 'darwin')
      expect(() => decryptSecret(blob)).toThrow()
      expect(() => encryptSecret('x', 'unavailable')).toThrow()
      expect(fs.readFileSync(file, 'utf8')).toBe('{not json')
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})
