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

const { initSecrets } = await import('../../../src/main/core/secrets')
initSecrets(fs.mkdtempSync(path.join(os.tmpdir(), 'cyber-mouse-secrets-')), 'linux')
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
    // corrupt primary recovers from the encrypted backup copy
    fs.writeFileSync(file, '{corrupt', { mode: 0o600 })
    assert.equal(createPassphraseStore(file).load().get('/legacy/key'), 'legacy-pass')
    assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).v, 2)
    // an unreadable legacy entry must never be overwritten by a later save
    fs.writeFileSync(file, JSON.stringify({ '/legacy/key': 42 }), { mode: 0o600 })
    fs.rmSync(file + '.bak', { force: true })
    assert.throws(() => store.save('/other/key', 'x'), /passphrase_store_unreadable/)
    assert.equal(JSON.parse(fs.readFileSync(file, 'utf8'))['/legacy/key'], 42)
    fs.writeFileSync(file, JSON.stringify({ v: 2, blob: Buffer.from('enc:{"a":"b"}').toString('base64') }), {
      mode: 0o600,
    })
    store.save('/home/user/.ssh/id_test', 'test-only-passphrase')
    store.forgetAll()
    assert.equal(fs.existsSync(file), false)
    assert.equal(fs.existsSync(file + '.bak'), false)
    assert.equal(store.load().size, 0)
    // generation: newer primary beats older backup; tie goes to primary
    const blob = (v: object) => Buffer.from('enc:' + JSON.stringify(v)).toString('base64')
    fs.writeFileSync(file, JSON.stringify({ v: 2, generation: 5, blob: blob({ k: 'new' }) }), { mode: 0o600 })
    fs.writeFileSync(file + '.bak', JSON.stringify({ v: 2, generation: 3, blob: blob({ k: 'old' }) }), { mode: 0o600 })
    assert.equal(createPassphraseStore(file).load().get('k'), 'new')
    fs.writeFileSync(file + '.bak', JSON.stringify({ v: 2, generation: 5, blob: blob({ k: 'tie-bak' }) }), {
      mode: 0o600,
    })
    assert.equal(createPassphraseStore(file).load().get('k'), 'new')
    // higher-generation backup beats primary (crash between writes)
    fs.writeFileSync(file + '.bak', JSON.stringify({ v: 2, generation: 9, blob: blob({ k: 'bak-new' }) }), {
      mode: 0o600,
    })
    assert.equal(createPassphraseStore(file).load().get('k'), 'bak-new')
    // forget tombstone beats a surviving backup (crash mid-forget)
    fs.writeFileSync(file, JSON.stringify({ v: 2, forgotten: true }), { mode: 0o600 })
    assert.equal(createPassphraseStore(file).load().size, 0)
    assert.equal(fs.existsSync(file + '.bak'), false)
    // primary missing, backup present: recovers (not a forget state)
    store.save('k2', 'v2')
    fs.rmSync(file)
    assert.equal(createPassphraseStore(file).load().get('k2'), 'v2')
    // forgetAll with keychain unavailable: tombstone fallback, no resurrection
    available = false
    store.forgetAll()
    available = true
    assert.equal(createPassphraseStore(file).load().size, 0)
    assert.equal(fs.existsSync(file), false)
    assert.equal(fs.existsSync(file + '.bak'), false)
    // tombstone generation beats surviving backup; next save stays above it
    fs.writeFileSync(file, JSON.stringify({ v: 2, forgotten: true, generation: 20 }), { mode: 0o600 })
    fs.writeFileSync(file + '.bak', JSON.stringify({ v: 2, generation: 7, blob: blob({ old: 'gone' }) }), {
      mode: 0o600,
    })
    // keep the backup undeletable-looking by restoring it after load cleanup
    assert.equal(createPassphraseStore(file).load().size, 0)
    fs.writeFileSync(file, JSON.stringify({ v: 2, forgotten: true, generation: 20 }), { mode: 0o600 })
    fs.writeFileSync(file + '.bak', JSON.stringify({ v: 2, generation: 7, blob: blob({ old: 'gone' }) }), {
      mode: 0o600,
    })
    store.save('x', 'y')
    assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).generation, 21)
    assert.equal(createPassphraseStore(file).load().get('old'), undefined)
    assert.equal(createPassphraseStore(file).load().get('x'), 'y')
    // crash after empty-store write, before unlinks: nothing resurrects
    fs.writeFileSync(file, JSON.stringify({ v: 2, generation: 10, blob: blob({}) }), { mode: 0o600 })
    fs.writeFileSync(file + '.bak', JSON.stringify({ v: 2, generation: 10, blob: blob({}) }), { mode: 0o600 })
    assert.equal(createPassphraseStore(file).load().size, 0)
    fs.rmSync(file + '.bak')
    assert.equal(createPassphraseStore(file).load().size, 0)
    // forgetAll leaves nothing that can resurrect passphrases
    store.forgetAll()
    assert.equal(fs.existsSync(file), false)
    assert.equal(fs.existsSync(file + '.bak'), false)
    assert.equal(createPassphraseStore(file).load().size, 0)
  } finally {
    available = true
    fs.rmSync(dir, { recursive: true, force: true })
  }
})
