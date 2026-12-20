// macOS secrets: local AES-256-GCM key file, no Keychain prompt; legacy
// safeStorage blobs decrypt once and migrate to the local format.
import { describe, expect, it, vi } from 'vitest'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

vi.mock('electron', () => ({
  safeStorage: {
    isEncryptionAvailable: () => true,
    encryptString: (value: string) => Buffer.from('enc:' + value),
    decryptString: (value: Buffer) => value.toString().replace(/^enc:/, ''),
  },
}))

const { initSecrets, encryptSecret, decryptSecret, isLegacySecret } = await import('../../../src/main/core/secrets')

describe('macOS local secret store', () => {
  it('round-trips without safeStorage and keeps the key file mode 600', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cyber-mouse-secrets-'))
    try {
      initSecrets(dir, 'darwin')
      const blob = encryptSecret('hunter2', 'unavailable')
      expect(blob.startsWith('cm1:')).toBe(true)
      expect(blob).not.toContain('hunter2')
      expect(decryptSecret(blob)).toBe('hunter2')
      expect(fs.statSync(path.join(dir, 'secret-key')).mode & 0o777).toBe(0o600)
      // a fresh init (next launch) reads the same key file, no prompt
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
      const migrated = encryptSecret('old-pass', 'unavailable')
      expect(migrated.startsWith('cm1:')).toBe(true)
      expect(isLegacySecret(migrated)).toBe(false)
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})
