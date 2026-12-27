// Fork addition: local configuration sealed with ML-KEM-1024 + X25519 (KEM-DEM, AES-256-GCM),
// identity private keys wrapped by the OS keychain; sealed files fail closed.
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
    decryptString: (value: Buffer) => {
      const text = value.toString()
      if (!text.startsWith('enc:')) throw new Error('cannot decrypt')
      return text.slice(4)
    },
  },
}))

const { initSecrets } = await import('../../../src/main/core/secrets')
initSecrets(fs.mkdtempSync(path.join(os.tmpdir(), 'cyber-mouse-secrets-')), 'linux')
const { createConfigCodec, isSealed } = await import('../../../src/main/core/config-crypto')
const { ItemFolder, JsonFile } = await import('../../../src/main/core/json-store')

it('config crypto: seal/open, tamper and wrong-place refusal, identity persistence', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cyber-mouse-config-'))
  try {
    const codec = createConfigCodec(dir)
    assert(codec)
    const sealed = codec.seal('{"host":"secret.example"}', 'srv1.json')
    assert(isSealed(sealed))
    assert(!sealed.includes('secret.example'))
    assert.equal(JSON.parse(sealed).kem, 'ML-KEM-1024+X25519')
    assert.equal(codec.open(sealed, 'srv1.json'), '{"host":"secret.example"}')
    // bound to its place, and tampering is refused
    assert.throws(() => codec.open(sealed, 'srv2.json'))
    const tampered = JSON.parse(sealed) as { data: string }
    tampered.data = Buffer.from('x'.repeat(24)).toString('base64')
    assert.throws(() => codec.open(JSON.stringify(tampered), 'srv1.json'))
    // identity file holds no clear private key, mode 600, and reopens across launches
    const identityFile = path.join(dir, 'config-identity.json')
    assert.equal(fs.statSync(identityFile).mode & 0o777, 0o600)
    const again = createConfigCodec(dir)
    assert(again)
    assert.equal(again.open(sealed, 'srv1.json'), '{"host":"secret.example"}')
    // another machine's identity cannot open it
    const other = fs.mkdtempSync(path.join(os.tmpdir(), 'cyber-mouse-config-other-'))
    try {
      assert.throws(() => createConfigCodec(other)?.open(sealed, 'srv1.json'))
    } finally {
      fs.rmSync(other, { recursive: true, force: true })
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
})

it('config crypto: no keychain means no sealing, and sealed stores fail closed', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cyber-mouse-config-plain-'))
  try {
    available = false
    assert.equal(createConfigCodec(dir), null)
    available = true
    const codec = createConfigCodec(dir)
    assert(codec)
    const source = () => codec
    // legacy plaintext is read only in the one-time migration window, then sealed
    const serversDir = path.join(dir, 'servers')
    const id = '11111111-1111-4111-8111-111111111111'
    fs.mkdirSync(serversDir)
    fs.writeFileSync(path.join(serversDir, id + '.json'), JSON.stringify({ id, host: 'h.example', order: 0 }))
    const migrating = new ItemFolder<{ id: string; host: string; order?: number }>(() => serversDir, source, {
      allowPlaintext: () => true,
    })
    assert.equal(migrating.load()[0]?.host, 'h.example')
    assert.equal(migrating.plaintextSeen, true)
    migrating.save(migrating.load())
    const onDisk = fs.readFileSync(path.join(serversDir, id + '.json'), 'utf8')
    assert(isSealed(onDisk) && !onDisk.includes('h.example'))
    // after migration, plaintext injection into the folder is refused
    const folder = new ItemFolder<{ id: string; host: string; order?: number }>(() => serversDir, source)
    assert.equal(folder.load()[0]?.host, 'h.example')
    const evilId = '22222222-2222-4222-8222-222222222222'
    fs.writeFileSync(
      path.join(serversDir, evilId + '.json'),
      JSON.stringify({ id: evilId, host: 'evil.example', fp: 'attacker' }),
    )
    assert.throws(() => folder.load(), /Refusing plaintext/)
    fs.rmSync(path.join(serversDir, evilId + '.json'))
    // a traversal id can never redirect a write outside the folder
    assert.throws(() => folder.save([{ id: '../secret-identity', host: 'x' }]), /not a UUID/)
    // a sealed item with no identity errors instead of being skipped (and deleted on save)
    const blind = new ItemFolder<{ id: string }>(
      () => serversDir,
      () => null,
    )
    assert.throws(() => blind.load(), /sealed config/)
    // groups file: same fail-closed rule instead of the empty fallback
    const groups = new JsonFile<string[]>(() => path.join(dir, 'groups.json'), source)
    groups.write(['g1'])
    assert.deepEqual(groups.read([]), ['g1'])
    const blindGroups = new JsonFile<string[]>(
      () => path.join(dir, 'groups.json'),
      () => null,
    )
    assert.throws(() => blindGroups.read([]), /sealed config/)
  } finally {
    available = true
    fs.rmSync(dir, { recursive: true, force: true })
  }
})
