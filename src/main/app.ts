// The composition root: the services every feature shares, then the features themselves.
import { execFile } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { app, powerMonitor } from 'electron'
import type { AppContext, Platform } from './core/app-context'
import { AppLock } from './core/app-lock'
import { audit, initAuditLog } from './core/audit-log'
import { createConfigCodec } from './core/config-crypto'
import { ConfigState } from './core/config-state'
import { biometricAvailable, biometricUnlock } from './core/biometric'
import { ConnectionRegistry } from './core/connections'
import { HostKeyPins } from './core/hostkey-pins'
import { setLockGate } from './core/ipc'
import { SealedStoreRegistry } from './core/sealed-stores'
import { KeyHelperManager, keyHelperBinaryPath } from './core/key-helper'
import type { WorkspaceExtension } from './core/extension'
import { translator } from './core/i18n'
import { ServerDirectory } from './core/server-directory'
import { initSecrets } from './core/secrets'
import { SettingsStore } from './core/settings-store'
import { formatFingerprint, SshConnector } from './core/ssh-connector'
import { createLocalExtension } from './core/local-extension'
import { WindowHost } from './core/window-host'
import { registerCertificates } from './features/certificates/ipc'
import { registerBackupAndSecurity } from './features/config-transfer/ipc'
import { DbLogins } from './features/databases/logins'
import { LogFavorites } from './features/logs/ipc'
import { registerDatabases } from './features/databases/ipc'
import { registerDocker } from './features/docker/ipc'
import { registerFiles } from './features/files/ipc'
import { registerHealth } from './features/health/ipc'
import { registerKeys } from './features/keys/ipc'
import { registerKube } from './features/kube/ipc'
import { registerLogs } from './features/logs/ipc'
import { registerNotifications } from './features/notifications/ipc'
import { registerProcesses } from './features/processes/ipc'
import { registerSchedules } from './features/schedules/ipc'
import { registerServerFeatures } from './features/servers/ipc'
import { applyNativeTheme, registerSettingsFeatures } from './features/settings/ipc'
import { registerSync } from './features/sync/ipc'
import { registerTerminals } from './features/terminal/ipc'
import { registerTransfers } from './features/transfers/ipc'
import { registerTunnels } from './features/tunnels/ipc'

// Rust key helper: holds file keys and signs outside Electron; when the
// Touch ID lock is on, every signature also asks for the fingerprint
function createKeyHelper(platform: Platform, userData: string, t: (key: string) => string) {
  if (platform.isWin) return undefined
  const helper = new KeyHelperManager(
    keyHelperBinaryPath(process.resourcesPath, app.getAppPath()),
    `${userData}/run`,
    () => biometricUnlock(t('lock.touch_id_reason')),
  )
  app.on('before-quit', () => helper.dispose())
  return helper
}

// eslint-disable-next-line max-lines-per-function -- composition root wiring
export function createContext(platform: Platform): AppContext {
  const userData = app.getPath('userData')
  initSecrets(userData)
  initAuditLog(userData)
  const window = new WindowHost()
  const settings = new SettingsStore(userData, platform.isMas)
  const t = translator(() => settings.current.lang)
  // created lazily: safeStorage is not usable before the app is ready (Linux).
  // A null codec (no keychain yet) is never cached: the next call retries, so
  // a transient keychain failure cannot downgrade the whole session.
  let configCodec: ReturnType<typeof createConfigCodec> | undefined
  const localCodec = () => {
    configCodec ??= createConfigCodec(userData) ?? undefined
    return configCodec ?? null
  }
  const registry = new SealedStoreRegistry(userData)
  const hostKeyPins = new HostKeyPins(userData)
  const lock = new AppLock(
    () => settings.current.biometricLock === true,
    () => t('lock.touch_id_reason'),
  )
  setLockGate(channel => lock.assertChannelAllowed(channel))
  const config = new ConfigState({
    root: () => settings.configRoot,
    userData,
    isCustom: () => !!settings.current.configPath.trim(),
    check: () => settings.checkConfigRoot(t('config.unavailable')),
    // seal everywhere, including a custom/shared/cloud folder: plaintext
    // secrets must never land in a synced folder. The identity lives on this
    // machine only, so a shared folder is readable only here; use the age
    // backup to move configuration between machines.
    codec: () => localCodec(),
    registry,
  })
  const dbLogins = new DbLogins(
    () => settings.configRoot,
    () => t('err.keychain'),
    {
      codec: () => localCodec(),
      registry,
      isCustom: () => !!settings.current.configPath.trim(),
    },
  )
  const logFavorites = new LogFavorites(
    () => settings.configRoot,
    () => localCodec(),
    registry,
    { isCustom: () => !!settings.current.configPath.trim() },
  )
  const servers = new ServerDirectory(config, t)
  const keyHelper = createKeyHelper(platform, userData, t)
  const connections = new ConnectionRegistry(window, () => t('err.lost'))
  const ctx: AppContext = {
    app,
    platform,
    window,
    settings,
    config,
    servers,
    connections,
    t,
    codec: () => localCodec(),
    hostKeyPins,
    lock,
    dbLogins,
    logFavorites,
    userData,
    extension: undefined as unknown as WorkspaceExtension,
    ssh: new SshConnector({
      extension: () => ctx.extension,
      t,
      persistServers: () => config.persistServers(),
      isMas: platform.isMas,
      isWin: platform.isWin,
      agentForward: serverId => settings.forwardsAgentTo(serverId),
      keyHelper,
      gateSignatures: () => settings.current.biometricLock === true && biometricAvailable(),
      hostKeyPins,
      strictPostQuantumKex: () => settings.current.strictPostQuantumKex === true,
      confirmHostKey: async (server, fingerprint) => {
        const { response } = await window.showMessageBox({
          type: 'question',
          buttons: [t('hostkey.trust'), t('btn.cancel')],
          defaultId: 1,
          cancelId: 1,
          message: t('hostkey.title', { server: server.name }),
          detail:
            t('hostkey.detail', {
              host: `${server.user}@${server.host}:${server.port}`,
              fingerprint: formatFingerprint(fingerprint),
            }) + (hostKeyPins.loadError ? `\n\n${t('hostkey.pins_unreadable')}` : ''),
        })
        audit(response === 0 ? 'hostkey.trusted' : 'hostkey.refused', {
          server: server.name,
          host: server.host,
          port: server.port,
        })
        return response === 0
      },
    }),
  }
  return ctx
}

/** Periodic refresh interval. */
const REFRESH_INTERVAL = 6 * 60 * 60 * 1000

/** What the application lifecycle (index.ts) needs from the features. */
export interface Features {
  onReady(): void
  onWindowLoaded(): void
  onQuit(): void
  receiveInvite(argv: string[]): void
}

function registerOperations(ctx: AppContext) {
  registerHealth(ctx)
  registerProcesses(ctx)
  registerSchedules(ctx)
  registerCertificates(ctx)
  registerKeys(ctx)
  registerDocker(ctx)
  registerKube(ctx)
  registerDatabases(ctx)
  registerNotifications(ctx)
  return registerLogs(ctx)
}

function loadConfigurationNow(ctx: AppContext, logFavorites: { load(): void }): void {
  ctx.config.loadAll()
  logFavorites.load()
  if (ctx.config.loadError) return
  // legacy pins migrate only from this machine's own folder; a shared
  // folder's fingerprints prompt once instead of being trusted
  if (!ctx.settings.current.configPath.trim()) {
    try {
      ctx.hostKeyPins.importLegacy(ctx.config.servers)
    } catch (error) {
      console.warn('Host-key pin migration failed:', (error as Error).message)
    }
  }
  if (ctx.config.remappedIds.size && ctx.settings.remapServerIds(ctx.config.remappedIds)) ctx.settings.trySave()
}

/** SMB was removed in 2.5.18: unmount shares a crash of an older build left mounted. */
function cleanupLegacySmb(ctx: AppContext): void {
  if (process.platform !== 'darwin' || ctx.platform.isMas) return
  execFile('mount', [], (_error, stdout) => {
    try {
      for (const m of stdout.matchAll(/on (\S*cyberdog-smb-\S*) \(smbfs/g)) {
        const mountPoint = m[1] ?? ''
        execFile('umount', [mountPoint], () => {
          try {
            fs.rmdirSync(mountPoint)
          } catch {
            // already gone or not empty
          }
        })
      }
      for (const name of fs.readdirSync(os.tmpdir()).filter(n => n.startsWith('cyberdog-smb-'))) {
        try {
          fs.rmdirSync(path.join(os.tmpdir(), name))
        } catch {
          // still mounted; a later launch retries
        }
      }
    } catch {
      // best-effort cleanup only
    }
  })
}

export function registerFeatures(ctx: AppContext): Features {
  ctx.extension = createLocalExtension()
  ctx.servers.extension = ctx.extension
  const serverFeatures = registerServerFeatures(ctx)
  const files = registerFiles(ctx, serverId => sync.serverOpened(serverId))
  const transfers = registerTransfers(ctx, files.connections)
  const sync = registerSync(ctx, transfers, files.connections)
  const terminals = registerTerminals(ctx)
  const logFavorites = registerOperations(ctx)
  registerBackupAndSecurity(ctx)
  const applySettings = () => {
    transfers.transfers.setLimit(ctx.settings.current.maxTransfers)
  }
  const loadConfiguration = () => loadConfigurationNow(ctx, logFavorites)
  registerSettingsFeatures(ctx, { configRootChanged: loadConfiguration, applied: applySettings })
  const tunnels = registerTunnels(ctx)
  serverFeatures.setTunnelRemover(serverId => tunnels.removeServer(serverId))
  serverFeatures.setSyncRemover(serverId => sync.removeServer(serverId))
  return {
    onReady() {
      cleanupLegacySmb(ctx)
      // watch events may have been missed while asleep
      powerMonitor.on('resume', () => sync.rescanAll())
      ctx.settings.load(ctx.app.getLocale().slice(0, 2))
      ctx.lock.init()
      applySettings()
      applyNativeTheme(ctx.settings.current.theme)
      setInterval(() => ctx.extension.refresh().catch(() => {}), REFRESH_INTERVAL).unref()
      loadConfiguration()
    },
    onWindowLoaded() {
      const { configPath } = ctx.settings.current
      if (configPath && !fs.existsSync(configPath)) ctx.window.send('toast', ctx.t('config.unavailable'), true, 10000)
      if (ctx.settings.loadError)
        ctx.window.send(
          'toast',
          'Settings file is corrupt and was preserved: ' + ctx.settings.loadError.message,
          true,
          10000,
        )
      if (ctx.config.loadError) ctx.window.send('toast', ctx.config.loadError.message, true, 10000)
      else if (ctx.config.pathsLoadError) ctx.window.send('toast', ctx.t('config.paths_error'), true, 10000)
      else if (logFavorites.loadError) ctx.window.send('toast', logFavorites.loadError.message, true, 10000)
    },
    onQuit() {
      sync.close()
      terminals.close()
      ctx.connections.closeAll()
      files.dragCache.clear()
    },
    receiveInvite: () => undefined,
  }
}
