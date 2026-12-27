// Encrypted (age) backup export/import, the security:* lock channels, and
// the direct SSH/SFTP connection test. The plain ZIP import/export was
// removed by the owner and must not return; this file registers no ZIP path.
//
// Backup rules: device-owner authentication gates export/import on macOS;
// the whole payload is validated before anything is written; trust/routing
// fields from a backup are stripped with warnings; writes are atomic.
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import type { LogFavorite } from '@shared/ops/types'
import type { StoredServer } from '@shared/servers/types'
import type { AppContext } from '../../core/app-context'
import { audit } from '../../core/audit-log'
import { quarantineFile, writeFileAtomicSync } from '../../core/atomic-file'
import { deviceOwnerUnlock } from '../../core/biometric'
import { codecUsable } from '../../core/config-crypto'
import { handle } from '../../core/ipc'
import { decryptSecret, encryptSecret, secretContext } from '../../core/secrets'
import { createPassphraseStore } from '../keys/passphrase-store'
import { allGroups, allPaths } from '../servers/ipc'
import { guardImportedServers, validateBackupPayload } from './backup-import-guard'
import { registerTestConnection } from './test-connection'
import * as configTransfer from './config-transfer'
import { checkBackupPassphrase, decryptBackup, encryptBackup, MAX_BACKUP_BYTES } from './encrypted-backup'

const SECRET_FIELDS = ['pass', 'token', 'proxyPass'] as const
const SECRET_CONTEXTS = {
  pass: secretContext.serverPass,
  proxyPass: secretContext.serverProxyPass,
  token: secretContext.serverToken,
} as const
const secretFieldContext = (field: (typeof SECRET_FIELDS)[number], serverId: string): string =>
  SECRET_CONTEXTS[field](serverId)

function configData(ctx: AppContext) {
  const { groups, servers, actions, savedPaths } = ctx.config
  return { groups, servers, actions, paths: savedPaths }
}

function catalog(ctx: AppContext) {
  return {
    groups: allGroups(ctx),
    servers: ctx.servers.list().filter(s => !s.vaultId),
    actions: ctx.config.actions,
    paths: allPaths(ctx),
  }
}

async function requireBiometric(ctx: AppContext): Promise<void> {
  if (!(await deviceOwnerUnlock(ctx.t('backup.touch_id_reason')))) throw new Error(ctx.t('backup.touch_id_failed'))
}

const passphraseStore = (ctx: AppContext) => createPassphraseStore(path.join(ctx.userData, 'key-passphrases.json'))

function exportServer(server: StoredServer): Record<string, unknown> {
  const out: Record<string, unknown> = { ...server }
  for (const field of SECRET_FIELDS) {
    const blob = server[field]
    if (!blob) {
      Reflect.deleteProperty(out, field)
      continue
    }
    const plain = decryptSecret(blob, secretFieldContext(field, server.id))
    if (plain === undefined) throw new Error(`A stored secret for ${server.name} cannot be decrypted for backup`)
    out[field] = plain
  }
  Reflect.deleteProperty(out, 'fp') // host-key trust is local, never exported
  return out
}

async function exportEncryptedBackup(ctx: AppContext, passphrase: string) {
  const { app, config, t, window } = ctx
  checkBackupPassphrase(passphrase)
  if (config.loadError) throw config.loadError
  config.assertPathsReadable()
  await requireBiometric(ctx)
  const data = configTransfer.portable(configData(ctx))
  // secrets travel decrypted inside the age envelope, never in clear outside
  // it; a secret that cannot be decrypted stops the export instead of being
  // silently dropped from the backup
  const servers = config.servers.map(server => exportServer(server))
  const keyPassphrases = Object.fromEntries(passphraseStore(ctx).loadStrict())
  const endpointOf = (serverId: string) => {
    const server = config.servers.find(s => s.id === serverId)
    return server ? { host: server.host, port: server.port, user: server.user ?? '' } : null
  }
  const dbLogins = ctx.dbLogins
    .exportAll()
    .map(login => ({ ...login, server: endpointOf(login.serverId) }))
    .filter(login => login.server)
  const logFavorites = readFavoritesForBackup(ctx)
  const payload = { ...data, servers, keyPassphrases, dbLogins, logFavorites }
  const count = configTransfer.TYPES.reduce((n, key) => n + data[key].length, 0)
  if (!count) throw new Error(t('config.empty'))
  const bytes = await encryptBackup(payload, passphrase)
  const r = await window.showSaveDialog({
    defaultPath: path.join(app.getPath('downloads'), 'backup.age'),
    filters: [{ name: 'age encrypted backup', extensions: ['age'] }],
  })
  if (r.canceled || !r.filePath) return null
  writeFileAtomicSync(r.filePath, Buffer.from(bytes))
  audit('backup.exported', { count })
  return { path: r.filePath, count }
}

function readFavoritesForBackup(ctx: AppContext): LogFavorite[] {
  try {
    return ctx.logFavorites.list()
  } catch {
    throw new Error('Log favorites cannot be read for backup')
  }
}

function restoreSecrets(ctx: AppContext, bundle: configTransfer.Bundle, servers: StoredServer[]): void {
  for (const server of servers) {
    const source = bundle.servers.find(
      item => configTransfer.endpoint(item) === configTransfer.endpoint(server as unknown as configTransfer.Item),
    )
    if (!source) continue
    for (const field of SECRET_FIELDS) {
      const plain = source[field]
      if (typeof plain === 'string' && plain)
        server[field] = encryptSecret(plain, ctx.t('err.keychain'), secretFieldContext(field, server.id))
    }
  }
}

interface ImportedDbLogin {
  instanceId: string
  user: string
  database?: string
  pass?: string
  server?: { host: string; port: number; user: string }
}

const badText = (value: unknown, max: number, required = false): boolean =>
  value === undefined ? required : typeof value !== 'string' || value.length > max || (required && !value)

function validDbLogin(login: ImportedDbLogin): boolean {
  if (!login || typeof login !== 'object') return false
  if (badText(login.instanceId, 200, true) || badText(login.user, 128, true)) return false
  if (badText(login.database, 128) || badText(login.pass, 4096)) return false
  return !!login.server && typeof login.server.host === 'string' && typeof login.server.user === 'string'
}

function validateDbLogins(value: unknown): ImportedDbLogin[] {
  if (value === undefined) return []
  if (!Array.isArray(value) || value.length > 5000) throw new Error('Invalid backup: dbLogins')
  return value.map(entry => {
    const login = entry as ImportedDbLogin
    if (!validDbLogin(login)) throw new Error('Invalid backup: dbLogins entry')
    return login
  })
}

function validateLogFavorites(value: unknown): LogFavorite[] {
  if (value === undefined) return []
  if (!Array.isArray(value) || value.length > 500) throw new Error('Invalid backup: logFavorites')
  return value.map(entry => {
    const favorite = entry as LogFavorite
    if (!favorite || typeof favorite.text !== 'string' || favorite.text.length > 2000)
      throw new Error('Invalid backup: logFavorites entry')
    return {
      id: crypto.randomUUID(),
      name: String(favorite.name || favorite.text || 'Log').slice(0, 60),
      source: favorite.source,
      text: favorite.text,
      level: favorite.level || 'all',
    } as LogFavorite
  })
}

function snapshotImport(ctx: AppContext): ImportSnapshot {
  const { settings } = ctx
  // every destination store must be readable before the first write, and is
  // snapshotted so a failure mid-import rolls back instead of leaving a
  // mixed state (config replaced, extras half-applied)
  // An unreadable store (e.g. plaintext left in a custom folder after the
  // upgrade) must not block the very import meant to recover it: preserve
  // its exact bytes as the rollback source and continue. Abort only when
  // even preservation fails.
  const rawOrNull = (file: string): Buffer | null => {
    try {
      return fs.readFileSync(file)
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null
      throw error
    }
  }
  const favoritesFile = path.join(settings.configRoot, 'log-favorites.json')
  const dbLoginsFile = path.join(settings.configRoot, 'db-logins.json')
  let favorites: LogFavorite[] = []
  let rawFavorites: Buffer | null | undefined
  try {
    favorites = ctx.logFavorites.list()
  } catch {
    rawFavorites = rawOrNull(favoritesFile)
  }
  let dbLoginsSnapshot: ImportSnapshot['dbLogins'] = []
  let rawDbLogins: Buffer | null | undefined
  try {
    dbLoginsSnapshot = ctx.dbLogins.exportAll()
  } catch {
    rawDbLogins = rawOrNull(dbLoginsFile)
  }
  const snapshot: ImportSnapshot = {
    config: structuredClone(configData(ctx)),
    passphrases: passphraseStore(ctx).loadStrict(),
    dbLogins: dbLoginsSnapshot,
    favorites,
    rawFavorites,
    rawDbLogins,
    favoritesFile,
    dbLoginsFile,
  }
  return snapshot
}

async function confirmImportWarnings(ctx: AppContext, warnings: string[]): Promise<boolean> {
  if (!warnings.length) return true
  const { response } = await ctx.window.showMessageBox({
    type: 'warning',
    buttons: [ctx.t('backup.import_anyway'), ctx.t('btn.cancel')],
    defaultId: 1,
    cancelId: 1,
    message: ctx.t('backup.dangerous_diffs'),
    detail: warnings.slice(0, 30).join('\n'),
  })
  return response === 0
}

async function importEncryptedBackup(ctx: AppContext, passphrase: string) {
  const { config, settings, t, window } = ctx
  if (typeof passphrase !== 'string' || !passphrase || passphrase.length > 1024)
    throw new Error('Wrong backup passphrase or damaged backup file')
  await requireBiometric(ctx)
  const r = await window.showOpenDialog({
    properties: ['openFile'],
    filters: [{ name: 'Encrypted backup (age, or legacy)', extensions: ['age', 'json'] }],
  })
  const file = r.filePaths[0]
  if (r.canceled || !file) return null
  if (fs.statSync(file).size > MAX_BACKUP_BYTES) throw new Error('Backup file exceeds 32 MB')
  const raw = fs.readFileSync(file)
  // full validation before anything is written
  const payload = validateBackupPayload(await decryptBackup(raw, passphrase))
  const dbLogins = validateDbLogins(payload.dbLogins)
  const logFavorites = validateLogFavorites(payload.logFavorites)
  const keyPassphrases = (payload.keyPassphrases ?? {}) as Record<string, string>
  const legacy = raw.toString('utf8').trimStart().startsWith('{')
  const bundle = Object.fromEntries(
    configTransfer.TYPES.map(kind => [kind, Array.isArray(payload[kind]) ? payload[kind] : []]),
  ) as unknown as configTransfer.Bundle
  settings.checkConfigRoot(t('config.unavailable'))
  const warnings = importWarnings(ctx, bundle, { legacy, keyPassphrases, dbLogins })
  if (!(await confirmImportWarnings(ctx, warnings))) return null
  const snapshot = snapshotImport(ctx)
  // merge + secret re-encryption happen on copies; replaceAll is the first write
  const result = configTransfer.merge(configData(ctx), bundle)
  const { groups, servers, actions, paths } = result.data as unknown as ReturnType<typeof configData>
  restoreSecrets(ctx, bundle, servers)
  try {
    // unreadable db-logins would make every set() throw: preserve it aside
    // (rollback still holds the exact bytes) so the recovery import can write
    if (snapshot.rawDbLogins) quarantineFile(snapshot.dbLoginsFile)
    config.replaceAll({ groups, servers, actions, savedPaths: paths })
    applyImportExtras(ctx, servers, { keyPassphrases, dbLogins, logFavorites })
  } catch (error) {
    const failed = rollbackImport(ctx, snapshot, { keyPassphrases, dbLogins })
    audit('backup.import_failed', { rollbackFailed: failed })
    throw new Error(
      failed.length
        ? `Backup import failed (${(error as Error).message}) and rollback could not restore: ${failed.join(', ')}. ` +
            'The configuration may be in a mixed state; re-import the backup or restore from your previous copy.'
        : `Backup import failed and was rolled back: ${(error as Error).message}`,
      { cause: error },
    )
  }
  audit('backup.imported', { added: result.added, skipped: result.skipped, warnings: warnings.length })
  return { ...catalog(ctx), added: result.added, skipped: result.skipped }
}

function importWarnings(
  ctx: AppContext,
  bundle: configTransfer.Bundle,
  extras: { legacy: boolean; keyPassphrases: Record<string, string>; dbLogins: ImportedDbLogin[] },
): string[] {
  const warnings = guardImportedServers(bundle, ctx.config.servers as unknown as configTransfer.Item[])
  if (extras.legacy) warnings.unshift('Legacy AES backup format — re-export as age after importing')
  if (bundle.actions.length)
    warnings.push(`${bundle.actions.length} quick action script(s) from the backup will be added`)
  const passCount = Object.keys(extras.keyPassphrases).length
  if (passCount) warnings.push(`${passCount} remembered key passphrase(s) from the backup will be stored`)
  if (extras.dbLogins.length)
    warnings.push(`${extras.dbLogins.length} database login(s) from the backup will be stored`)
  return warnings
}

interface ImportSnapshot {
  config: ReturnType<typeof configData>
  passphrases: Map<string, string>
  dbLogins: ReturnType<AppContext['dbLogins']['exportAll']>
  favorites: LogFavorite[]
  /** exact pre-import bytes when the store was unreadable (undefined = readable) */
  rawFavorites?: Buffer | null
  rawDbLogins?: Buffer | null
  favoritesFile: string
  dbLoginsFile: string
}

/** Best-effort restore of every store an import may have touched. Returns failed store names. */
function rollbackImport(
  ctx: AppContext,
  snapshot: ImportSnapshot,
  extras: { keyPassphrases: Record<string, string>; dbLogins: ImportedDbLogin[] },
): string[] {
  const failed: string[] = []
  const attempt = (label: string, fn: () => void) => {
    try {
      fn()
    } catch (error) {
      failed.push(label)
      console.error(`Backup import rollback (${label}) failed:`, error)
    }
  }
  const { groups, servers, actions, paths } = snapshot.config
  attempt('config', () => ctx.config.replaceAll({ groups, servers, actions, savedPaths: paths }))
  attempt('passphrases', () => {
    const store = passphraseStore(ctx)
    for (const keyId of Object.keys(extras.keyPassphrases)) {
      const before = snapshot.passphrases.get(keyId)
      if (before === undefined) store.forget(keyId)
      else store.save(keyId, before)
    }
  })
  attempt('dbLogins', () => {
    if (snapshot.rawDbLogins !== undefined) {
      if (snapshot.rawDbLogins === null) fs.rmSync(snapshot.dbLoginsFile, { force: true })
      else writeFileAtomicSync(snapshot.dbLoginsFile, snapshot.rawDbLogins)
      return
    }
    const before = new Map(snapshot.dbLogins.map(l => [`${l.serverId}\n${l.instanceId}`, l]))
    for (const login of ctx.dbLogins.exportAll()) {
      const key = `${login.serverId}\n${login.instanceId}`
      if (!before.has(key)) ctx.dbLogins.set(login.serverId, login.instanceId, null as never)
    }
    for (const login of snapshot.dbLogins)
      ctx.dbLogins.set(login.serverId, login.instanceId, {
        user: login.user,
        database: login.database,
        pass: login.pass,
      } as never)
  })
  attempt('favorites', () => {
    if (snapshot.rawFavorites !== undefined) {
      if (snapshot.rawFavorites === null) fs.rmSync(snapshot.favoritesFile, { force: true })
      else writeFileAtomicSync(snapshot.favoritesFile, snapshot.rawFavorites)
      ctx.logFavorites.load()
      return
    }
    ctx.logFavorites.replaceAll(snapshot.favorites)
  })
  return failed
}

function applyImportExtras(
  ctx: AppContext,
  servers: StoredServer[],
  extras: { keyPassphrases: Record<string, string>; dbLogins: ImportedDbLogin[]; logFavorites: LogFavorite[] },
): void {
  const store = passphraseStore(ctx)
  for (const [keyId, value] of Object.entries(extras.keyPassphrases)) store.save(keyId, value)
  for (const login of extras.dbLogins) {
    const server = servers.find(
      s =>
        login.server &&
        s.host.trim().toLowerCase() === login.server.host.trim().toLowerCase() &&
        s.port === (login.server.port || 22) &&
        (s.user ?? '') === login.server.user,
    )
    if (server)
      ctx.dbLogins.set(server.id, login.instanceId, {
        user: login.user,
        database: login.database ?? '',
        pass: login.pass ?? '',
      } as never)
  }
  if (!extras.logFavorites.length) return
  const existing = (() => {
    try {
      return ctx.logFavorites.list()
    } catch {
      return [] as LogFavorite[]
    }
  })()
  const seen = new Set(existing.map(f => `${f.source}\n${f.text}`))
  ctx.logFavorites.replaceAll([...existing, ...extras.logFavorites.filter(f => !seen.has(`${f.source}\n${f.text}`))])
}

export function registerBackupAndSecurity(ctx: AppContext): void {
  handle('backup:export-encrypted', passphrase => exportEncryptedBackup(ctx, passphrase))
  handle('backup:import-encrypted', passphrase => importEncryptedBackup(ctx, passphrase))
  handle('security:storage-status', () => ({
    keychain: codecUsable(ctx.codec()),
    customFolder: !!ctx.settings.current.configPath.trim(),
  }))
  handle('security:unlock', () => ctx.lock.unlock())
  registerTestConnection(ctx)
  handle('bastions:forget-trust', async rawId => {
    const server = ctx.config.servers.find(s => s.id === rawId)
    if (!server) throw new Error('server_not_found')
    const { response } = await ctx.window.showMessageBox({
      type: 'warning',
      buttons: [ctx.t('hostkey.forget'), ctx.t('btn.cancel')],
      defaultId: 1,
      cancelId: 1,
      message: ctx.t('hostkey.forget_title', { server: server.name }),
      detail: ctx.t('hostkey.forget_detail', { host: `${server.host}:${server.port}` }),
    })
    if (response !== 0) return { forgotten: false }
    ctx.hostKeyPins.forget(server.host, server.port)
    const next = ctx.config.servers.map(s => {
      if (s.id !== server.id) return s
      const copy = { ...s }
      Reflect.deleteProperty(copy, 'fp')
      return copy
    })
    ctx.config.replaceList('servers', next)
    audit('hostkey.forgotten', { server: server.name, host: server.host, port: server.port })
    return { forgotten: true }
  })
}
