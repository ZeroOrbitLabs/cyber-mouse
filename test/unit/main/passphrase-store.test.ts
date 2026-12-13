// Fork addition: remembered key passphrases are encrypted at rest, mode 600, forgettable.
import { it, vi } from 'vitest'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

let available = true
vi.mock('electron', () => ({
  safeStorage: {
    isEncryptionAvailable: () => available,
    encryptString: (value: string) => Buffer.from('enc:' + value),
    decryptString: (value: Buffer) => value.toString().replace(/^enc:/, ''),
  },
}))

const { createPassphraseStore } = await import('../../../src/main/features/keys/passphrase-store')

it('passphrase store', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cyberdog-passphrases-'))
  const file = path.join(dir, 'key-passphrases.json')
  try {
    const store = createPassphraseStore(file)
    assert.equal(store.load().size, 0)
    store.save('/home/user/.ssh/id_test', 'test-only-passphrase')
    assert.equal(fs.statSync(file).mode & 0o777, 0o600)
    assert(!fs.readFileSync(file, 'utf8').includes('test-only-passphrase'))
    assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).v, 2)
    assert.equal(createPassphraseStore(file).load().get('/home/user/.ssh/id_test'), 'test-only-passphrase')
    available = false
    assert.throws(() => store.save('/home/user/.ssh/id_other', 'x'), /keychain_unavailable/)
    available = true
    store.forget('/home/user/.ssh/id_test')
    assert.equal(store.load().size, 0)
    // legacy per-entry format migrates to the single blob on load
    fs.writeFileSync(file, JSON.stringify({ '/legacy/key': Buffer.from('enc:legacy-pass').toString('base64') }), {
      mode: 0o600,
    })
    assert.equal(createPassphraseStore(file).load().get('/legacy/key'), 'legacy-pass')
    assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).v, 2)
    store.save('/home/user/.ssh/id_test', 'test-only-passphrase')
    store.forgetAll()
    assert.equal(fs.existsSync(file), false)
    assert.equal(store.load().size, 0)
  } finally {
    available = true
    fs.rmSync(dir, { recursive: true, force: true })
  }
})
