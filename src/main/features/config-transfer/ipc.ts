// Exporting and importing the configuration as a ZIP, and importing servers from other clients (FileZilla, WinSCP,
// Cyberduck…, see import/import-main.ts).
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { dialog, ipcMain } from 'electron'
import type { ServerDraft } from '@shared/servers/types'
import type { AppContext } from '../../core/app-context'
import { deviceOwnerAuthAvailable, deviceOwnerUnlock } from '../../core/biometric'
import { keychainAvailable } from '../../core/secrets'
import { audit } from '../../core/audit-log'
import { handle } from '../../core/ipc'
import { decryptOrEmpty, encryptSecret } from '../../core/secrets'
import { createPassphraseStore } from '../keys/passphrase-store'
import { decryptBackup, encryptBackup } from './encrypted-backup'
import { guardImportedServers, validateBackupPayload } from './backup-import-guard'
import * as importMain from '../import/import-main'
import { ServerEditor } from '../servers/server-editor'
import * as configTransfer from './config-transfer'

type Data = ReturnType<typeof configTransfer.portable>

/** The configuration as the export and the merge see it. */
function configData(ctx: AppContext) {
  const { groups, servers, actions, savedPaths } = ctx.config
  return { groups, servers, actions, paths: savedPaths }
}

/** What the export dialog lists: the servers of secret vaults stay out. */
function catalog(ctx: AppContext) {
  const { groups, actions, savedPaths } = ctx.config
  return { groups, servers: ctx.servers.list().filter(s => !s.vaultId), actions, paths: savedPaths }
}

async function exportConfiguration(ctx: AppContext, selection: unknown) {
  const { app, config, extension, t, window } = ctx
  config.assertPathsReadable()
  // portable server references come before filtering: a path can target an existing server on import
  let data = configTransfer.select(
    configTransfer.portable(configData(ctx)),
    // select() checks the selection
    configTransfer.withServerItems(configData(ctx), selection as configTransfer.Selection),
  ) as Data
  if (extension.prepareExport) data = extension.prepareExport(data) as Data
  const lists = data as Record<string, unknown[] | undefined>
  const count = configTransfer.TYPES.reduce((n: number, key: string) => n + (lists[key]?.length ?? 0), 0)
  if (!count) throw new Error(t('config.empty'))
  const r = await window.showSaveDialog({
    defaultPath: path.join(app.getPath('downloads'), 'cyberdog-config.zip'),
    filters: [{ name: 'Zip', extensions: ['zip'] }],
  })
  if (r.canceled || !r.filePath) return null
  configTransfer.writeBundle(data, r.filePath, extension.bundleOptions?.(data) as object | undefined)
  return { path: r.filePath, count }
}

async function importConfiguration(ctx: AppContext) {
  const { config, extension, settings, t, window } = ctx
  const r = await window.showOpenDialog({
    properties: ['openFile'],
    filters: [{ name: 'Cyber Mouse configuration ZIP', extensions: ['zip'] }],
  })
  const file = r.filePaths[0]
  if (r.canceled || !file) return null
  const bundle = configTransfer.readBundle(file, extension.readBundleOptions?.() as object | undefined)
  settings.checkConfigRoot(t('config.unavailable'))
  config.assertPathsReadable()
  const result = configTransfer.merge(configData(ctx), bundle, extension.finalizeImport as configTransfer.Finalize)
  // the merge checked every item it added
  const { groups, servers, actions, paths } = result.data as unknown as ReturnType<typeof configData>
  config.replaceAll({ groups, servers, actions, savedPaths: paths })
  return { ...catalog(ctx), added: result.added, skipped: result.skipped }
}

const SECRET_FIELDS = ['pass', 'token', 'proxyPass'] as const

/** Device-owner gate for backup actions: Touch ID, or the macOS account
 * password when there is no Touch ID — never unauthenticated on macOS. */
async function requireBiometric(ctx: AppContext): Promise<void> {
  if (!(await deviceOwnerUnlock(ctx.t('backup.touch_id_reason')))) throw new Error(ctx.t('backup.touch_id_failed'))
}

async function exportEncryptedBackup(ctx: AppContext, passphrase: string) {
  const { app, config, t, window } = ctx
  config.assertPathsReadable()
  await requireBiometric(ctx)
  const data = configTransfer.portable(configData(ctx)) as unknown as Record<string, Record<string, unknown>[]>
  // the encrypted backup is the full backup: secrets travel decrypted inside
  // the age envelope, never in clear outside it
  const servers = (config.servers as unknown as Record<string, unknown>[]).map(server => ({
    ...server,
    ...Object.fromEntries(
      SECRET_FIELDS.map(field => [field, decryptOrEmpty(server[field] as string | undefined) || undefined]),
    ),
  }))
  const keyPassphrases = Object.fromEntries(
    createPassphraseStore(path.join(app.getPath('userData'), 'key-passphrases.json')).load(),
  )
  const payload = { ...data, servers, keyPassphrases }
  const count = configTransfer.TYPES.reduce((n: number, key: string) => n + (data[key]?.length ?? 0), 0)
  if (!count) throw new Error(t('config.empty'))
  const bytes = await encryptBackup(payload, passphrase)
  const r = await window.showSaveDialog({
    // neutral name: no host, date or count leaks through the filename
    defaultPath: path.join(app.getPath('downloads'), 'backup.age'),
    filters: [{ name: 'age encrypted backup', extensions: ['age'] }],
  })
  if (r.canceled || !r.filePath) return null
  fs.writeFileSync(r.filePath, bytes, { mode: 0o600 })
  audit('backup.exported', { count })
  return { path: r.filePath, count }
}

// restore the secrets the merge deliberately strips, re-encrypted for this
// machine's keychain, matched to servers by their endpoint identity
function restoreSecrets(ctx: AppContext, bundle: configTransfer.Bundle, servers: Record<string, unknown>[]): void {
  const incoming = bundle.servers as Record<string, unknown>[]
  for (const server of servers) {
    const source = incoming.find(item => configTransfer.endpoint(item) === configTransfer.endpoint(server))
    if (!source) continue
    for (const field of SECRET_FIELDS) {
      const plain = source[field]
      if (typeof plain === 'string' && plain) server[field] = encryptSecret(plain, ctx.t('err.keychain'))
    }
  }
}

function restoreKeyPassphrases(ctx: AppContext, keyPassphrases: unknown): void {
  if (!keyPassphrases || typeof keyPassphrases !== 'object' || Array.isArray(keyPassphrases)) return
  const store = createPassphraseStore(path.join(ctx.app.getPath('userData'), 'key-passphrases.json'))
  for (const [keyId, value] of Object.entries(keyPassphrases))
    if (typeof value === 'string' && value) store.save(keyId, value)
}

async function importEncryptedBackup(ctx: AppContext, passphrase: string) {
  const { config, settings, t, window } = ctx
  await requireBiometric(ctx)
  const r = await window.showOpenDialog({
    properties: ['openFile'],
    filters: [{ name: 'Encrypted backup (age, or legacy)', extensions: ['age', 'json'] }],
  })
  const file = r.filePaths[0]
  if (r.canceled || !file) return null
  if (fs.statSync(file).size > 32 * 1024 * 1024) throw new Error('Backup file exceeds 32 MB')
  const raw = fs.readFileSync(file)
  const payload = validateBackupPayload(await decryptBackup(raw, passphrase))
  const legacy = raw.toString('utf8').trimStart().startsWith('{')
  const bundle = Object.fromEntries(
    configTransfer.TYPES.map(kind => [kind, Array.isArray(payload[kind]) ? payload[kind] : []]),
  ) as unknown as configTransfer.Bundle
  settings.checkConfigRoot(t('config.unavailable'))
  config.assertPathsReadable()
  // trust/routing fields are stripped; dangerous differences need explicit confirmation
  const warnings = guardImportedServers(bundle, config.servers as unknown as Record<string, unknown>[])
  if (legacy) warnings.unshift('Legacy AES backup format — re-export as age after importing')
  if (warnings.length) {
    const { response } = await window.showMessageBox({
      type: 'warning',
      buttons: [t('backup.import_anyway'), t('btn.cancel')],
      defaultId: 1,
      cancelId: 1,
      message: t('backup.dangerous_diffs'),
      detail: warnings.slice(0, 30).join('\n'),
    })
    if (response !== 0) return null
  }
  const result = configTransfer.merge(configData(ctx), bundle)
  const { groups, servers, actions, paths } = result.data as unknown as ReturnType<typeof configData>
  restoreSecrets(ctx, bundle, servers as unknown as Record<string, unknown>[])
  config.replaceAll({ groups, servers, actions, savedPaths: paths })
  audit('backup.imported', { added: result.added, skipped: result.skipped, warnings: warnings.length })
  restoreKeyPassphrases(ctx, payload.keyPassphrases)
  return { ...catalog(ctx), added: result.added, skipped: result.skipped }
}

function registerClientImport(ctx: AppContext): void {
  const { config, servers, window } = ctx
  const editor = new ServerEditor(ctx)
  importMain.register({
    ipcMain,
    dialog,
    getWin: () => window.current,
    servers: () => config.servers,
    groups: () => config.groups,
    groupByName: (name: string) => config.groupByName(name),
    addGroup: (name: string) => {
      const group = { id: crypto.randomUUID(), name }
      config.groups.push(group)
      config.persistGroups()
      return group
    },
    saveServer: draft => editor.save(draft as ServerDraft),
    list: () => servers.list(),
  })
}

export function registerConfigTransfer(ctx: AppContext): void {
  handle('config:catalog', () => {
    ctx.settings.checkConfigRoot(ctx.t('config.unavailable'))
    ctx.config.assertPathsReadable()
    return catalog(ctx)
  })
  handle('config:export', selection => exportConfiguration(ctx, selection))
  handle('config:import', () => importConfiguration(ctx))
  handle('backup:export-encrypted', passphrase => exportEncryptedBackup(ctx, passphrase))
  handle('backup:import-encrypted', passphrase => importEncryptedBackup(ctx, passphrase))
  // lock-screen availability: native helper present (Touch ID or account password)
  handle('security:biometric-available', () => deviceOwnerAuthAvailable())
  handle('security:storage-status', () => ({
    keychain: keychainAvailable(),
    customFolder: !!ctx.settings.current.configPath.trim(),
  }))
  handle('security:unlock', () => deviceOwnerUnlock(ctx.t('lock.touch_id_reason')))
  registerClientImport(ctx)
}
