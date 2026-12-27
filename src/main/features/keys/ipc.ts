// SSH keys: the keys Cyber Mouse made or imported, the private keys of this computer, a server's authorized_keys.
import fs from 'node:fs'
import os from 'node:os'
import path, { posix } from 'node:path'
import { powerMonitor, shell } from 'electron'
import { utils as sshUtils } from 'ssh2'
import type { AuthorizedKey, LocalKey, PrivateKeyInfo } from '@shared/ops/types'
import type { AppContext } from '../../core/app-context'
import { handle } from '../../core/ipc'
import { call, exec } from '../../core/shell'
import { clearSecretCaches } from '../../core/secrets'
import { UNSUPPORTED_KEY_TYPE } from '../../core/ssh-connector'
import { stat } from '../files/sftp'
import * as localSshKeys from './local-ssh-keys'
import { createPassphraseStore, type PassphraseStore } from './passphrase-store'
import * as sshKeys from './ssh-keys'

const MAX_AUTHORIZED_KEYS = 2 * 1024 * 1024
const MAX_PASSPHRASE = 1024
/** SFTP's "no such file" */
const NO_SUCH_FILE = 2

async function remoteKeys(ctx: AppContext, connId: string): Promise<{ path: string; items: AuthorizedKey[] }> {
  const files = ctx.connections.files(connId)
  const file = posix.join(await call<string>(files, 'realpath', '.'), '.ssh/authorized_keys')
  try {
    if ((await stat(files, file)).size > MAX_AUTHORIZED_KEYS) throw new Error('authorized_keys exceeds 2 MB')
    const contents = await call<Buffer>(files, 'readFile', file)
    return { path: file, items: sshKeys.parseAuthorizedKeys(String(contents)) as AuthorizedKey[] }
  } catch (error) {
    if ((error as { code?: unknown }).code === NO_SUCH_FILE) return { path: file, items: [] }
    throw error
  }
}

type KeyStore = () => ReturnType<typeof sshKeys.createKeyStore>

function registerLocalKeys(ctx: AppContext, store: KeyStore, passphrases: PassphraseStore): void {
  const { app, platform, window } = ctx
  const containerKeys = () => path.join(app.getPath('userData'), 'keys')
  const list = () => store().list() as LocalKey[]
  handle('keys:list', list)
  handle('keys:available', () => localSshKeys.listPrivateKeys(os.homedir(), [containerKeys()]) as PrivateKeyInfo[])
  // the sandboxed build keeps a copy of the chosen key in its container
  handle('keys:choose', async () => {
    const r = await window.showOpenDialog({
      properties: ['openFile', 'showHiddenFiles'],
      defaultPath: path.join(app.getPath('home'), '.ssh'),
    })
    const file = r.filePaths[0]
    if (r.canceled || !file) return null
    const info = localSshKeys.readPrivateKey(file).info
    return (platform.isMas ? localSshKeys.copyIntoContainer(info.path, containerKeys()).info : info) as PrivateKeyInfo
  })
  handle('keys:generate', async options => {
    const key = await store().generate(options)
    let passphraseNotRemembered = false
    if (options.passphrase) {
      ctx.ssh.passphrases.set(key.privatePath, options.passphrase)
      try {
        passphrases.save(key.privatePath, options.passphrase)
      } catch (error) {
        // The key already exists on disk; a store failure must not report
        // generation as failed or hide the new key from the list.
        passphraseNotRemembered = true
        console.error('passphrase_remember_failed', error)
      }
    }
    return { keys: list(), passphraseNotRemembered }
  })
  handle('keys:import', async () => {
    const r = await window.showOpenDialog({
      properties: ['openFile'],
      defaultPath: path.join(os.homedir(), '.ssh'),
      filters: [{ name: 'SSH public key', extensions: ['pub'] }],
    })
    const file = r.filePaths[0]
    if (r.canceled || !file) return null
    store().importPublic(file)
    return list()
  })
  handle('keys:reveal', keyId => shell.showItemInFolder(store().get(keyId).publicPath))
}

function registerServerKeys(ctx: AppContext, store: KeyStore, passphrases: PassphraseStore): void {
  const { extension, servers, t } = ctx
  handle('keys:remote', connId => remoteKeys(ctx, connId))
  handle('keys:install', async (connId, keyId) => {
    const key = store().get(keyId)
    const result = await exec(ctx.connections.shell(connId).client, 'sh -s', {
      input: sshKeys.installScript(key.publicKey),
    })
    if (result.code !== 0) throw new Error(result.out || 'Public key installation failed')
    return { exists: result.out.trim() === 'EXISTS' }
  })
  // the server now signs in with this key
  handle('keys:use', async (serverId, keyId) => {
    const key = store().get(keyId)
    if (!key.hasPrivate) throw new Error(t('keys.no_private'))
    const server = await servers.resolve(serverId)
    if (server.vaultId) throw new Error('extension_managed')
    if (extension.owns(server.id))
      return extension.saveServer({ ...server, authMode: 'key', key: key.privatePath, syncCredentials: false })
    Object.assign(server, { key: key.privatePath, authMode: 'key' })
    delete server.pass
    delete server.keyData
    ctx.config.persistServers()
    return servers.list()
  })
  // the passphrase is kept for this session, and in the keychain too when the user opts in
  handle('keys:unlock', async (serverId, passphrase, remember) => {
    const server = await servers.resolve(serverId)
    if (typeof passphrase !== 'string' || passphrase.length > MAX_PASSPHRASE) throw new Error(t('keys.unlock_failed'))
    const auth = await extension.connectionAuth(server)
    const privateKey = auth?.privateKey || (server.key && fs.readFileSync(server.key))
    if (!privateKey) throw new Error(t('keys.unlock_failed'))
    const parsed = sshUtils.parseKey(privateKey, passphrase)
    if (parsed instanceof Error)
      throw new Error(t(UNSUPPORTED_KEY_TYPE.test(parsed.message) ? 'keys.unsupported_type' : 'keys.unlock_failed'))
    const keyId = server.key || 'cloud:' + server.id
    ctx.ssh.passphrases.set(keyId, passphrase)
    let remembered = true
    try {
      // Permanent by product requirement: closing the app, logging out,
      // restarting macOS, and updating must not make the user re-enter a
      // passphrase. The legacy remember flag/setting can no longer opt out;
      // forgetting is only the explicit keys:forget-passphrases action.
      void remember
      passphrases.save(keyId, passphrase)
    } catch (error) {
      // The passphrase is validated and held for this session, so the
      // connection must proceed; persistence failure is logged loudly
      // instead of re-prompting for a correct passphrase.
      remembered = false
      console.error('passphrase_remember_failed', error)
    }
    return remembered
  })
  handle('keys:forget-passphrases', () => {
    // Clear memory first: if the store forget throws, persistInMemory must
    // never re-save forgotten passphrases above the tombstone generation.
    // The decrypted-secret cache goes too, and unlink failures surface.
    ctx.ssh.passphrases.clear()
    clearSecretCaches()
    passphrases.forgetAll()
  })
}

let persistInMemory: (() => void) | undefined
export function persistRememberedPassphrases(): void {
  persistInMemory?.()
}
export function registerKeys(ctx: AppContext): void {
  // keys made or imported by Cyber Mouse: the files in ~/.ssh/cyberdog, their names in userData
  const store: KeyStore = () =>
    sshKeys.createKeyStore(
      path.join(os.homedir(), '.ssh', 'cyberdog'),
      path.join(ctx.app.getPath('userData'), 'ssh-keys.json'),
    )
  const passphrases = createPassphraseStore(path.join(ctx.app.getPath('userData'), 'key-passphrases.json'))
  const loadRemembered = () => {
    for (const [keyId, passphrase] of passphrases.load()) ctx.ssh.passphrases.set(keyId, passphrase)
  }
  loadRemembered()
  // If the launch-time Keychain read failed (app opened at login before the
  // Keychain was usable), retry from the permanent store before any prompt.
  ctx.ssh.reloadPassphrases = loadRemembered
  persistInMemory = () => {
    for (const [keyId, passphrase] of ctx.ssh.passphrases) {
      try {
        passphrases.save(keyId, passphrase)
      } catch (error) {
        console.error('passphrase_remember_failed', error)
      }
    }
  }
  // Always reload after sleep/screen lock: a failed helper/sign attempt may
  // have dropped the in-memory copy, but the permanent store must win.
  const reloadAfterWake = () => loadRemembered()
  powerMonitor.on('resume', reloadAfterWake)
  powerMonitor.on('unlock-screen', reloadAfterWake)
  registerLocalKeys(ctx, store, passphrases)
  registerServerKeys(ctx, store, passphrases)
}
