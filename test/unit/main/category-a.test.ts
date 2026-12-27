// Category A fixes: config durability/trust, host-key pins, app lock,
// age backup handlers, sealed auxiliary stores.
import { describe, it, vi } from 'vitest'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { utils as sshUtils } from 'ssh2'

const handlers = new Map<string, (event: unknown, ...args: unknown[]) => unknown>()
vi.mock('electron', () => ({
  ipcMain: {
    handle: (channel: string, handler: (event: unknown, ...args: unknown[]) => unknown) =>
      handlers.set(channel, handler),
    on: () => {},
  },
  safeStorage: {
    isEncryptionAvailable: () => true,
    encryptString: (value: string) => Buffer.from('enc:' + value),
    decryptString: (value: Buffer) => {
      const text = value.toString()
      if (!text.startsWith('enc:')) throw new Error('cannot decrypt')
      return text.slice(4)
    },
  },
  app: { getPath: () => os.tmpdir() },
  systemPreferences: { canPromptTouchID: () => false },
}))

vi.mock('../../../src/main/core/biometric', () => ({
  deviceOwnerUnlock: async () => true,
  biometricAvailable: () => false,
}))

const { trustSender } = await import('../../../src/main/core/ipc')
trustSender(1)
const invoke = async (channel: string, ...args: unknown[]): Promise<unknown> => {
  const handler = handlers.get(channel)
  if (!handler) throw new Error('no handler ' + channel)
  return handler({ sender: { id: 1 }, senderFrame: { parent: null } }, ...args)
}

const { writeFileAtomicSync, quarantineFile } = await import('../../../src/main/core/atomic-file')
const { createConfigCodec, isSealed } = await import('../../../src/main/core/config-crypto')
const { ConfigState } = await import('../../../src/main/core/config-state')
const { HostKeyPins } = await import('../../../src/main/core/hostkey-pins')
const { AppLock } = await import('../../../src/main/core/app-lock')
const { checkArgCaps } = await import('../../../src/main/core/ipc')
const { initSecrets, encryptSecret, decryptSecret, secretContext } = await import('../../../src/main/core/secrets')
const { SealedStoreRegistry } = await import('../../../src/main/core/sealed-stores')
const { SettingsStore, isValidDefaultEditor } = await import('../../../src/main/core/settings-store')
const { initAuditLog, audit } = await import('../../../src/main/core/audit-log')
const { DbLogins } = await import('../../../src/main/features/databases/logins')
const { LogFavorites } = await import('../../../src/main/features/logs/ipc')
const { SyncStore } = await import('../../../src/main/features/sync/pair-store')
const { ServerEditor } = await import('../../../src/main/features/servers/server-editor')
const { registerBackupAndSecurity } = await import('../../../src/main/features/config-transfer/ipc')
const { createPassphraseStore } = await import('../../../src/main/features/keys/passphrase-store')
const { copyIntoContainer } = await import('../../../src/main/features/keys/local-ssh-keys')
const backup = await import('../../../src/main/features/config-transfer/encrypted-backup')
const guard = await import('../../../src/main/features/config-transfer/backup-import-guard')

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'cyber-mouse-a-'))
const uuid = () => crypto.randomUUID()

function makeConfig(dir: string, root = dir) {
  initSecrets(dir, 'darwin')
  const codec = createConfigCodec(dir)
  assert(codec)
  const registry = new SealedStoreRegistry(dir)
  const config = new ConfigState({
    root: () => root,
    userData: dir,
    isCustom: () => root !== dir,
    check: () => {},
    codec: () => codec,
    registry,
  })
  return { codec, registry, config }
}

describe('atomic writes and quarantine', () => {
  it('writes mode 600 and quarantines instead of deleting', () => {
    const dir = tmp()
    try {
      const file = path.join(dir, 'x.json')
      fs.writeFileSync(file, 'old', { mode: 0o644 })
      writeFileAtomicSync(file, 'new')
      assert.equal(fs.readFileSync(file, 'utf8'), 'new')
      assert.equal(fs.statSync(file).mode & 0o777, 0o600)
      const quarantined = quarantineFile(file)
      assert(!fs.existsSync(file))
      assert.equal(fs.readFileSync(quarantined, 'utf8'), 'new')
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('config state durability and trust', () => {
  it('migrates plaintext once, then refuses injection; reseal is a no-op afterwards', () => {
    const dir = tmp()
    try {
      const id = uuid()
      fs.mkdirSync(path.join(dir, 'servers'))
      fs.writeFileSync(
        path.join(dir, 'servers', id + '.json'),
        JSON.stringify({ id, name: 'A', host: 'a.example', port: 22, user: 'u' }),
      )
      const { config } = makeConfig(dir)
      config.loadAll()
      assert.equal(config.loadError, null)
      assert.equal(config.servers[0]?.host, 'a.example')
      const sealed = fs.readFileSync(path.join(dir, 'servers', id + '.json'), 'utf8')
      assert(isSealed(sealed) && !sealed.includes('a.example'))
      const mtime = fs.statSync(path.join(dir, 'servers', id + '.json')).mtimeMs
      const again = makeConfig(dir).config
      again.loadAll()
      assert.equal(again.loadError, null)
      assert.equal(fs.statSync(path.join(dir, 'servers', id + '.json')).mtimeMs, mtime, 'no rewrite on normal launch')
      const evil = uuid()
      fs.writeFileSync(
        path.join(dir, 'servers', evil + '.json'),
        JSON.stringify({ id: evil, name: 'E', host: 'evil.example', port: 22, user: 'u', fp: 'attacker' }),
      )
      const third = makeConfig(dir).config
      third.loadAll()
      assert.match(third.loadError?.message ?? '', /Refusing plaintext/)
      assert(fs.existsSync(path.join(dir, 'servers', evil + '.json')), 'refused file is preserved')
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('corrupt groups block saving, are preserved, and replaceAll quarantines for recovery', () => {
    const dir = tmp()
    try {
      fs.writeFileSync(path.join(dir, 'groups.json'), '{"truncated":')
      const { config } = makeConfig(dir)
      config.loadAll()
      assert(config.loadError)
      assert.throws(() => config.persistGroups())
      assert.equal(fs.readFileSync(path.join(dir, 'groups.json'), 'utf8'), '{"truncated":')
      config.replaceAll({ servers: [], actions: [], groups: [{ id: uuid(), name: 'G' }], savedPaths: [] })
      assert.equal(config.loadError, null)
      assert.equal(config.groups[0]?.name, 'G')
      assert(
        fs.readdirSync(dir).some(name => name.startsWith('groups.json.corrupt-')),
        'corrupt file quarantined',
      )
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('legacy servers.json never overrides the folder and leftovers are removed after persist', () => {
    const dir = tmp()
    try {
      const id = uuid()
      fs.mkdirSync(path.join(dir, 'servers'))
      fs.writeFileSync(
        path.join(dir, 'servers', id + '.json'),
        JSON.stringify({ id, name: 'Folder', host: 'folder.example', port: 22, user: 'u' }),
      )
      fs.writeFileSync(
        path.join(dir, 'servers.json'),
        JSON.stringify([{ id: uuid(), name: 'Legacy', host: 'legacy.example', port: 22, user: 'u' }]),
      )
      fs.writeFileSync(path.join(dir, 'servers.json.migrated'), '[]')
      const { config } = makeConfig(dir)
      config.loadAll()
      assert.equal(config.servers.length, 1)
      assert.equal(config.servers[0]?.host, 'folder.example')
      assert(!fs.existsSync(path.join(dir, 'servers.json')))
      assert(!fs.existsSync(path.join(dir, 'servers.json.migrated')))
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('legacy secret blobs migrate to context-bound cm3 on disk during reseal', () => {
    const dir = tmp()
    try {
      initSecrets(dir, 'darwin')
      const id = uuid()
      const cm2 = encryptSecret('server-pass', 'unavailable')
      assert(cm2.startsWith('cm2:'))
      fs.mkdirSync(path.join(dir, 'servers'))
      fs.writeFileSync(
        path.join(dir, 'servers', id + '.json'),
        JSON.stringify({ id, name: 'A', host: 'a.example', port: 22, user: 'u', pass: cm2 }),
      )
      const { config, codec } = makeConfig(dir)
      config.loadAll()
      assert.equal(config.loadError, null)
      assert(config.servers[0]?.pass?.startsWith('cm3:'))
      const onDisk = codec.open(fs.readFileSync(path.join(dir, 'servers', id + '.json'), 'utf8'), `servers/${id}.json`)
      assert(JSON.parse(onDisk).pass.startsWith('cm3:'))
      assert.equal(decryptSecret(config.servers[0]?.pass, secretContext.serverPass(id)), 'server-pass')
      assert.throws(() => decryptSecret(config.servers[0]?.pass, secretContext.serverPass(uuid())))
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('host-key pins and server editor', () => {
  it('pins are endpoint-keyed, local, and forgettable', () => {
    const dir = tmp()
    try {
      const pins = new HostKeyPins(dir)
      pins.trust('Example.COM', 22, 'fp1')
      assert.equal(new HostKeyPins(dir).get('example.com', 22), 'fp1')
      assert.equal(pins.get('example.com', 2222), undefined)
      assert.equal(fs.statSync(path.join(dir, 'hostkey-pins.json')).mode & 0o777, 0o600)
      assert(pins.forget('example.com', 22))
      assert.equal(pins.get('example.com', 22), undefined)
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('rename keeps the pin; host change needs explicit confirmation; failure rolls back', async () => {
    const dir = tmp()
    try {
      const { config } = makeConfig(dir)
      const id = uuid()
      config.servers = [{ id, name: 'A', host: 'a.example', port: 22, user: 'u', fp: 'pinned' }]
      config.persistServers()
      let confirmResponse = 1
      const ctx = {
        config,
        t: (key: string) => key,
        extension: { handlesServerData: () => false, owns: () => false },
        window: { showMessageBox: async () => ({ response: confirmResponse }) },
        hostKeyPins: new HostKeyPins(dir),
        servers: { list: () => config.servers },
      } as never
      const editor = new ServerEditor(ctx)
      await editor.save({ id, name: 'Renamed', host: 'a.example', port: 22, user: 'u' })
      assert.equal(config.servers[0]?.fp, 'pinned', 'rename must not clear the pin')
      await assert.rejects(
        editor.save({ id, name: 'Renamed', host: 'b.example', port: 22, user: 'u' }),
        /hostkey_pin_kept/,
      )
      assert.equal(config.servers[0]?.host, 'a.example', 'cancelled edit leaves the live record untouched')
      assert.equal(config.servers[0]?.fp, 'pinned')
      confirmResponse = 0
      await editor.save({ id, name: 'Renamed', host: 'b.example', port: 22, user: 'u' })
      assert.equal(config.servers[0]?.host, 'b.example')
      assert.equal(config.servers[0]?.fp, undefined)
      config.loadError = new Error('blocked')
      await assert.rejects(editor.save({ id, name: 'Nope', host: 'b.example', port: 22, user: 'u' }), /blocked/)
      assert.equal(config.servers[0]?.name, 'Renamed', 'persist failure rolls back in memory')
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('app lock and IPC caps', () => {
  it('fails closed and gates sensitive channels', async () => {
    const lock = new AppLock(
      () => true,
      () => 'reason',
      () => true,
      async () => false,
    )
    lock.init()
    assert.equal(lock.locked, true)
    assert.throws(() => lock.assertChannelAllowed('servers:list'), /app_locked/)
    lock.assertChannelAllowed('security:unlock')
    lock.assertChannelAllowed('settings:get')
    assert.equal(await lock.unlock(), false)
    assert.equal(lock.locked, true)
    const okLock = new AppLock(
      () => true,
      () => 'reason',
      () => true,
      async () => true,
    )
    okLock.init()
    assert.equal(await okLock.unlock(), true)
    assert.equal(okLock.locked, false)
  })

  it('caps IPC argument size', () => {
    assert.throws(() => checkArgCaps(['x'.repeat(1_000_001)]), /too long/)
    assert.throws(() => checkArgCaps([Array.from({ length: 10_001 }, () => 1)]), /too long/)
    checkArgCaps([{ a: [1, 2, 3] }])
  })
})

describe('backup guards', () => {
  it('rejects space-only passphrases, weak/hostile KDF, and oversized payloads', async () => {
    assert.throws(() => backup.checkBackupPassphrase(' '.repeat(24)), /non-space/)
    assert.throws(() => backup.checkBackupPassphrase('short'), /at least 20/)
    backup.checkBackupPassphrase('correct horse battery staple')
    const bytes = Buffer.from(await backup.encryptBackup({ a: 1 }, 'correct horse battery staple'))
    const weak = bytes.toString('latin1').replace(/-> scrypt (\S+) 18/, '-> scrypt $1 10')
    await assert.rejects(backup.decryptBackup(Buffer.from(weak, 'latin1'), 'correct horse battery staple'), /too low/)
    const legacy = (kdf: object, cipher: object) =>
      JSON.stringify({ format: 'cyber-mouse-encrypted-backup', version: 1, kdf, cipher })
    const salt = crypto.randomBytes(16).toString('base64')
    const cipher = {
      name: 'aes-256-gcm',
      iv: crypto.randomBytes(12).toString('base64'),
      tag: crypto.randomBytes(16).toString('base64'),
      data: crypto.randomBytes(32).toString('base64'),
    }
    await assert.rejects(
      backup.decryptBackup(legacy({ name: 'scrypt', salt, N: 1000, r: 8, p: 1 }, cipher), 'whatever-passphrase'),
      /Not an encrypted/,
      'non-power-of-two / low N refused',
    )
    await assert.rejects(
      backup.decryptBackup(legacy({ name: 'scrypt', salt: 42, N: 32768, r: 8, p: 1 }, cipher), 'whatever-passphrase'),
      /Not an encrypted/,
      'typed salt refused',
    )
    const huge = {
      servers: Array.from({ length: 4000 }, () => ({
        a: 1,
        b: 2,
        c: 3,
        d: 4,
        e: 5,
        f: 6,
        g: 7,
        h: 8,
        i: 9,
        j: 10,
        k: 11,
        l: 12,
        m: 13,
        n: 14,
        o: 15,
        p: 16,
        q: 17,
        r: 18,
        s: 19,
        t: 20,
        u: 21,
        v: 22,
        w: 23,
        x: 24,
        y: 25,
        z: 26,
        aa: 27,
        ab: 28,
        ac: 29,
        ad: 30,
        ae: 31,
        af: 32,
        ag: 33,
        ah: 34,
        ai: 35,
        aj: 36,
        ak: 37,
        al: 38,
        am: 39,
        an: 40,
        ao: 41,
        ap: 42,
        aq: 43,
        ar: 44,
        as: 45,
        at: 46,
        au: 47,
        av: 48,
        aw: 49,
        ax: 50,
      })),
    }
    assert.throws(() => guard.validateBackupPayload(huge), /too large/)
  })

  it('strips pins/routing and warns about key paths', () => {
    const bundle = {
      groups: [],
      actions: [],
      paths: [],
      servers: [
        {
          name: 'S',
          host: 'h.example',
          port: 22,
          user: 'u',
          fp: 'attacker',
          agentForward: true,
          key: '/home/u/.ssh/id',
        },
      ],
    }
    const warnings = guard.guardImportedServers(bundle as never, [])
    assert.equal((bundle.servers[0] as Record<string, unknown>).fp, undefined)
    assert.equal((bundle.servers[0] as Record<string, unknown>).agentForward, undefined)
    assert(warnings.some(w => w.includes('fingerprint')))
    assert(warnings.some(w => w.includes('key path')))
  })
})

describe('sealed auxiliary stores', () => {
  it('db-logins, favorites and sync pairs/snapshots seal; corrupt files error', () => {
    const dir = tmp()
    try {
      const { codec, registry } = makeConfig(dir)
      const logins = new DbLogins(
        () => dir,
        () => 'no',
        { codec: () => codec, registry },
      )
      const serverId = uuid()
      logins.set(serverId, 'pg1', { user: 'dbuser', database: 'app', pass: 'db-pass' })
      const raw = fs.readFileSync(path.join(dir, 'db-logins.json'), 'utf8')
      assert(isSealed(raw) && !raw.includes('dbuser'))
      assert.equal(logins.get(serverId, 'pg1')?.pass, 'db-pass')
      logins.removeServer(serverId)
      assert.equal(logins.get(serverId, 'pg1'), null)
      fs.writeFileSync(path.join(dir, 'db-logins.json'), 'corrupt')
      assert.throws(() => logins.get(serverId, 'pg1'), /Refusing plaintext|corrupt/)

      const favorites = new LogFavorites(
        () => dir,
        () => codec,
        registry,
      )
      favorites.load()
      favorites.add({ name: 'err', text: 'ERROR', source: 'journal', level: 'all' } as never)
      assert(isSealed(fs.readFileSync(path.join(dir, 'log-favorites.json'), 'utf8')))
      fs.writeFileSync(path.join(dir, 'log-favorites.json'), 'corrupt')
      const broken = new LogFavorites(
        () => dir,
        () => codec,
        registry,
      )
      broken.load()
      assert(broken.loadError)
      assert.throws(() => broken.add({ text: 'x' } as never))

      const pairId = uuid()
      const store = new SyncStore(path.join(dir, 'sync-pairs.json'), path.join(dir, 'sync'), {
        codec: () => codec,
        registry,
      })
      store.persist([
        {
          id: pairId,
          serverId,
          local: '/tmp/a',
          remote: '/srv',
          deleteRemote: false,
          excludes: '',
          watch: false,
          bookmark: 'secret-bookmark',
          created: 1,
        },
      ])
      const pairsRaw = fs.readFileSync(path.join(dir, 'sync-pairs.json'), 'utf8')
      assert(isSealed(pairsRaw) && !pairsRaw.includes('secret-bookmark'))
      assert.equal(store.load()[0]?.bookmark, 'secret-bookmark')
      store.saveSnapshot(pairId, { 'a.txt': { l: [1, 2], r: [1, 2] } } as never)
      assert(isSealed(fs.readFileSync(path.join(dir, 'sync', pairId + '.json'), 'utf8')))
      fs.writeFileSync(path.join(dir, 'sync', pairId + '.json'), 'corrupt')
      assert.throws(() => store.snapshot(pairId), /Refusing plaintext|corrupt/)
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('settings: corrupt file preserved, defaults not written, editor validated', () => {
    const dir = tmp()
    try {
      fs.writeFileSync(path.join(dir, 'settings.json'), '{"biometricLock": tru')
      const store = new SettingsStore(dir, false)
      store.load('en')
      assert(store.loadError)
      assert.equal(fs.readFileSync(path.join(dir, 'settings.json'), 'utf8'), '{"biometricLock": tru')
      store.applyPatch({ biometricLock: true })
      store.save()
      assert(fs.readdirSync(dir).some(n => n.startsWith('settings.json.corrupt-')))
      assert.equal(JSON.parse(fs.readFileSync(path.join(dir, 'settings.json'), 'utf8')).biometricLock, true)
      assert.equal(fs.statSync(path.join(dir, 'settings.json')).mode & 0o777, 0o600)
      assert(isValidDefaultEditor('internal'))
      assert(isValidDefaultEditor('Visual Studio Code'))
      assert(!isValidDefaultEditor('x; rm -rf /'))
      assert.throws(() => store.applyPatch({ defaultEditor: 'a|b' }), /invalid_default_editor/)
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('audit log rotates and never follows a planted symlink', () => {
    const dir = tmp()
    try {
      const target = path.join(dir, 'target.log')
      fs.writeFileSync(target, 'keep')
      fs.symlinkSync(target, path.join(dir, 'audit.log'))
      initAuditLog(dir, 200)
      audit('test.event', { n: 1 })
      assert.equal(fs.readFileSync(target, 'utf8'), 'keep', 'symlink target untouched')
      assert(!fs.lstatSync(path.join(dir, 'audit.log')).isSymbolicLink())
      for (let i = 0; i < 10; i++) audit('test.event', { n: i, pad: 'x'.repeat(80) })
      assert(fs.existsSync(path.join(dir, 'audit.log.1')), 'rotated')
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('MAS key copy replaces a planted symlink at mode 600', () => {
    const dir = tmp()
    try {
      const pair = sshUtils.generateKeyPairSync('ed25519')
      const source = path.join(dir, 'id_test')
      fs.writeFileSync(source, pair.private, { mode: 0o600 })
      const container = path.join(dir, 'container')
      fs.mkdirSync(container, { mode: 0o755 })
      const victim = path.join(dir, 'victim')
      fs.writeFileSync(victim, 'keep')
      fs.symlinkSync(victim, path.join(container, 'id_test'))
      const copied = copyIntoContainer(source, container)
      assert.equal(fs.readFileSync(victim, 'utf8'), 'keep')
      assert.equal(fs.statSync(copied.info.path).mode & 0o777, 0o600)
      assert.equal(fs.statSync(container).mode & 0o777, 0o700)
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('corrupt sealed-store registry fails closed', () => {
    const dir = tmp()
    try {
      fs.writeFileSync(path.join(dir, 'sealed-stores.json'), 'corrupt')
      const registry = new SealedStoreRegistry(dir)
      assert.equal(registry.allowsPlaintext('servers'), false)
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('age backup handlers round-trip', () => {
  it('export, wipe, import restores servers/secrets/passphrases/db-logins/favorites; legacy restores too', async () => {
    const dir = tmp()
    try {
      const { codec, registry, config } = makeConfig(dir)
      const serverId = uuid()
      config.servers = [
        {
          id: serverId,
          name: 'Prod',
          host: 'prod.example',
          port: 22,
          user: 'deploy',
          fp: 'local-pin',
          pass: encryptSecret('server-pass', 'no', secretContext.serverPass(serverId)),
        },
      ]
      config.groups = [{ id: uuid(), name: 'G' }]
      config.persistServers()
      config.persistGroups()
      const dbLogins = new DbLogins(
        () => dir,
        () => 'no',
        { codec: () => codec, registry },
      )
      dbLogins.set(serverId, 'pg1', { user: 'dbuser', database: 'app', pass: 'db-pass' })
      const logFavorites = new LogFavorites(
        () => dir,
        () => codec,
        registry,
      )
      logFavorites.load()
      logFavorites.add({ name: 'err', text: 'ERROR', source: 'journal', level: 'all' } as never)
      createPassphraseStore(path.join(dir, 'key-passphrases.json')).save('/home/u/.ssh/id_test', 'key-pass')
      const backupFile = path.join(dir, 'backup.age')
      let openFile = backupFile
      const ctx = {
        app: { getPath: () => dir },
        userData: dir,
        config,
        codec: () => codec,
        dbLogins,
        logFavorites,
        hostKeyPins: new HostKeyPins(dir),
        lock: new AppLock(
          () => false,
          () => 'r',
          () => false,
          async () => true,
        ),
        settings: { current: { configPath: '' }, configRoot: dir, checkConfigRoot: () => {} },
        servers: { list: () => config.servers },
        extension: { groups: () => [], paths: () => [] },
        t: (key: string) => key,
        window: {
          showSaveDialog: async () => ({ canceled: false, filePath: backupFile }),
          showOpenDialog: async () => ({ canceled: false, filePaths: [openFile] }),
          showMessageBox: async () => ({ response: 0 }),
          sendUntyped: () => {},
        },
        ssh: {
          connect: async () => {
            throw new Error('no network in test')
          },
        },
      } as never
      handlers.clear()
      registerBackupAndSecurity(ctx)
      for (const channel of [
        'backup:export-encrypted',
        'backup:import-encrypted',
        'security:storage-status',
        'security:unlock',
        'bastions:test',
        'bastions:cancel',
      ])
        assert(handlers.has(channel), channel + ' handler registered')
      assert.equal(await invoke('security:unlock'), true)
      const status = (await invoke('security:storage-status')) as { keychain: boolean }
      assert.equal(status.keychain, true)
      await assert.rejects(invoke('bastions:test', { type: 'ftp', host: 'h', user: 'u' }, 'a1'), /removed|FTP|2\.5/)
      const exported = (await invoke('backup:export-encrypted', 'correct horse battery staple')) as { count: number }
      assert(exported.count >= 2)
      assert.equal(fs.statSync(backupFile).mode & 0o777, 0o600)
      // wipe
      config.replaceAll({ servers: [], actions: [], groups: [], savedPaths: [] })
      dbLogins.removeServer(serverId)
      logFavorites.replaceAll([])
      createPassphraseStore(path.join(dir, 'key-passphrases.json')).forgetAll()
      const imported = (await invoke('backup:import-encrypted', 'correct horse battery staple')) as {
        added: Record<string, number>
      }
      assert.equal(imported.added.servers, 1)
      const restored = config.servers[0]
      assert(restored)
      assert.equal(restored.host, 'prod.example')
      assert.equal(restored.fp, undefined, 'host-key pin is never restored from a backup')
      assert.equal(decryptSecret(restored.pass, secretContext.serverPass(restored.id)), 'server-pass')
      assert.equal(dbLogins.get(restored.id, 'pg1')?.pass, 'db-pass')
      assert.equal(logFavorites.list().length, 1)
      assert.equal(
        createPassphraseStore(path.join(dir, 'key-passphrases.json')).load().get('/home/u/.ssh/id_test'),
        'key-pass',
      )
      // legacy AES backup from an older version still restores
      const salt = crypto.randomBytes(16)
      const iv = crypto.randomBytes(12)
      const kdf = { name: 'scrypt', salt: salt.toString('base64'), N: 32768, r: 8, p: 1 }
      const key = crypto.scryptSync('legacy passphrase here', salt, 32, {
        N: 32768,
        r: 8,
        p: 1,
        maxmem: 128 * 1024 * 1024,
      })
      const cipher = crypto.createCipheriv('aes-256-gcm', key, iv)
      const payload = {
        groups: [],
        actions: [],
        paths: [],
        servers: [{ name: 'Legacy', host: 'legacy.example', port: 22, user: 'u', pass: 'legacy-pass' }],
      }
      const data = Buffer.concat([cipher.update(JSON.stringify(payload), 'utf8'), cipher.final()])
      openFile = path.join(dir, 'legacy.json')
      fs.writeFileSync(
        openFile,
        JSON.stringify({
          format: 'cyber-mouse-encrypted-backup',
          version: 1,
          kdf,
          cipher: {
            name: 'aes-256-gcm',
            iv: iv.toString('base64'),
            tag: cipher.getAuthTag().toString('base64'),
            data: data.toString('base64'),
          },
        }),
      )
      await invoke('backup:import-encrypted', 'legacy passphrase here')
      const legacy = config.servers.find(s => s.host === 'legacy.example')
      assert(legacy)
      assert.equal(decryptSecret(legacy.pass, secretContext.serverPass(legacy.id)), 'legacy-pass')
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  }, 60_000)
})

describe('round-2/3 review regressions', () => {
  it('AppLock starts locked until init proves the setting is off', () => {
    const off = new AppLock(
      () => false,
      () => 'reason',
      () => false,
      async () => false,
    )
    assert.equal(off.locked, true)
    off.init()
    assert.equal(off.locked, false)
    const on = new AppLock(
      () => true,
      () => 'reason',
      () => false,
      async () => false,
    )
    on.init()
    assert.equal(on.locked, true)
  })

  it('legacy pin import runs once; a forgotten pin never resurrects', () => {
    const dir = tmp()
    const pins = new HostKeyPins(dir)
    const servers = [{ host: 'Example.com', port: 22, fp: 'SHA256:abc' }]
    assert.equal(pins.importLegacy(servers), 1)
    assert.equal(pins.get('example.com', 22), 'SHA256:abc')
    assert.equal(pins.forget('example.com', 22), true)
    assert.equal(pins.importLegacy(servers), 0)
    assert.equal(pins.get('example.com', 22), undefined)
  })

  it('corrupt registry: markMigrated preserves bytes and never reopens plaintext', () => {
    const dir = tmp()
    fs.writeFileSync(path.join(dir, 'sealed-stores.json'), 'corrupt')
    const registry = new SealedStoreRegistry(dir)
    assert.equal(registry.allowsPlaintext('servers'), false)
    registry.markMigrated('servers')
    assert.equal(registry.allowsPlaintext('servers'), false)
    assert.equal(registry.allowsPlaintext('actions'), false)
    const preserved = fs.readdirSync(dir).filter(name => name.includes('.corrupt-'))
    assert.equal(preserved.length, 1)
    assert.equal(fs.readFileSync(path.join(dir, preserved[0]), 'utf8'), 'corrupt')
    const fresh = new SealedStoreRegistry(dir)
    assert.equal(fresh.allowsPlaintext('groups'), false)
  })

  it('custom folder never gets a plaintext window, even with an empty registry', () => {
    const dir = tmp()
    const root = tmp()
    fs.mkdirSync(path.join(root, 'servers'), { recursive: true })
    const id = uuid()
    fs.writeFileSync(
      path.join(root, 'servers', `${id}.json`),
      JSON.stringify({ id, name: 'injected', host: 'evil.example', port: 22, user: 'x', type: 'ssh' }),
    )
    const { config } = makeConfig(dir, root)
    config.loadAll()
    assert(config.loadError, 'plaintext in a custom folder must be refused')
    assert.equal(config.servers.length, 0)
  })
})
