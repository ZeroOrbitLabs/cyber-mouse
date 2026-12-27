// Settings, the session restored at launch, and the external applications offered by "Edit with…".
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { nativeTheme, shell } from 'electron'
import { LIGHT_THEMES, type SessionTab, type SettingsPatch } from '@shared/settings/types'
import type { AppContext } from '../../core/app-context'
import { writeFileAtomicSync } from '../../core/atomic-file'
import { ConfigState } from '../../core/config-state'
import * as configPath from '../../core/config-path'
import { isFolderPath } from '../../core/settings-store'
import { DbLogins } from '../databases/logins'
import { LogFavorites } from '../logs/ipc'
import { handle, listen } from '../../core/ipc'
import * as sessionState from '../../core/session-state'
import { persistRememberedPassphrases } from '../keys/ipc'

export interface SettingsHooks {
  /** the configuration folder changed: everything is read again from the new one */
  configRootChanged(): void
  /** a setting another service follows changed (auto-download, parallel transfers) */
  applied(): void
}

/** Light themes give light native controls; the others dark ones. */
export function applyNativeTheme(theme: string): void {
  if (theme === 'system') nativeTheme.themeSource = 'system'
  else nativeTheme.themeSource = LIGHT_THEMES.includes(theme) ? 'light' : 'dark'
}

/** Trial-loads a candidate configuration folder without writing anything. */
function trialLoad(ctx: AppContext, target: string): void {
  const trial = new ConfigState({
    root: () => target,
    userData: ctx.userData,
    isCustom: () => true,
    check: () => {},
    codec: ctx.codec,
    registry: ctx.config.registry,
  })
  trial.loadAll({ trial: true })
  if (trial.loadError) throw trial.loadError
  if (trial.pathsLoadError) throw trial.pathsLoadError
  // db-logins and log-favorites must be readable there too
  new DbLogins(
    () => target,
    () => ctx.t('err.keychain'),
    { codec: ctx.codec, registry: ctx.config.registry, trial: true },
  ).exportAll()
  const favorites = new LogFavorites(() => target, ctx.codec, ctx.config.registry, { trial: true })
  favorites.load()
  if (favorites.loadError) throw favorites.loadError
}

/**
 * Changes the configuration folder: validate, stage any copy, trial-load,
 * and only then switch the setting. A partial copy or an unreadable target
 * (sealed under another identity, plaintext after migration, corrupt file)
 * leaves the previous folder and setting untouched.
 */
const nestedFolders = (target: string, previousRoot: string): boolean =>
  target.startsWith(path.resolve(previousRoot) + path.sep) || path.resolve(previousRoot).startsWith(target + path.sep)

/** Copies the configuration via a staging folder; a partial copy never lands. */
function stageCopy(ctx: AppContext, previousRoot: string, target: string): void {
  const staging = `${target}.cyber-mouse-staging-${crypto.randomBytes(6).toString('hex')}`
  try {
    configPath.copyCyberdogConfig(previousRoot, staging)
    trialLoad(ctx, staging)
    for (const name of fs.readdirSync(staging)) {
      const to = path.join(target, name)
      if (fs.existsSync(to)) throw new Error(`Configuration target already contains ${name}`)
      fs.renameSync(path.join(staging, name), to)
    }
    fs.rmdirSync(staging)
  } catch (error) {
    fs.rmSync(staging, { recursive: true, force: true })
    throw error
  }
}

function changeConfigPath(ctx: AppContext, patch: SettingsPatch, previousRoot: string, hooks: SettingsHooks): void {
  const settings = ctx.settings.current
  if (typeof patch.configPath !== 'string' || !isFolderPath(patch.configPath)) throw new Error('invalid_config_path')
  const nextPath = patch.configPath.trim()
  if (nextPath === settings.configPath) return
  if (!nextPath) {
    trialLoad(ctx, ctx.userData)
    settings.configPath = ''
    hooks.configRootChanged()
    return
  }
  const target = path.resolve(nextPath)
  if (target === path.resolve(previousRoot)) {
    settings.configPath = target === ctx.userData ? '' : target
    return
  }
  if (nestedFolders(target, previousRoot)) throw new Error('invalid_config_path: nested configuration folders')
  fs.mkdirSync(target, { recursive: true, mode: 0o700 })
  if (!configPath.hasCyberdogConfig(target) && patch.copyConfigOnChange) stageCopy(ctx, previousRoot, target)
  trialLoad(ctx, target)
  settings.configPath = target
  hooks.configRootChanged()
  if (ctx.config.loadError) {
    const error = ctx.config.loadError
    settings.configPath = previousRoot === ctx.userData ? '' : previousRoot
    hooks.configRootChanged()
    throw error
  }
}

function registerSettings(ctx: AppContext, hooks: SettingsHooks): void {
  const { settings, platform } = ctx
  handle('settings:get', () => settings.current)
  handle('settings:set', patch => {
    if (!patch || typeof patch !== 'object' || Array.isArray(patch)) throw new Error('invalid_settings')
    const before = settings.snapshot()
    const previousRoot = settings.configRoot
    try {
      settings.applyPatch(patch)
      if (patch.restoreConnections === false) forgetSession(ctx)
      if (!platform.isMas && 'configPath' in patch) changeConfigPath(ctx, patch, previousRoot, hooks)
      hooks.applied()
      persistRememberedPassphrases()
      settings.save()
    } catch (error) {
      const rootChanged = settings.configRoot !== previousRoot
      settings.restore(before)
      if (rootChanged) hooks.configRootChanged()
      throw error
    }
    applyNativeTheme(settings.current.theme)
    return settings.current
  })
  handle('settings:config-status', dir => {
    if (typeof dir !== 'string' || dir.length > 1024) throw new Error('invalid_config_path')
    const target = path.resolve(dir.trim())
    return { path: target, hasConfig: configPath.hasCyberdogConfig(target) }
  })
  handle('settings:pick-config', async () => {
    const r = await ctx.window.showOpenDialog({
      defaultPath: settings.current.configPath || ctx.app.getPath('userData'),
      properties: ['openDirectory', 'createDirectory'],
    })
    return r.canceled ? null : (r.filePaths[0] ?? null)
  })
}

const sessionFile = (ctx: AppContext) => path.join(ctx.app.getPath('userData'), 'session.json')

function forgetSession(ctx: AppContext): void {
  try {
    fs.unlinkSync(sessionFile(ctx))
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
  }
}

/** The tabs to open again at launch: only servers that still exist, and only from the same configuration. */
function registerSession(ctx: AppContext): void {
  const { settings, config } = ctx
  handle('session:get', () => {
    if (!settings.current.restoreConnections) return []
    try {
      const saved = JSON.parse(fs.readFileSync(sessionFile(ctx), 'utf8')) as { configRoot: string; tabs: unknown }
      if (saved.configRoot !== settings.configRoot) return []
      return sessionState.normalizeSession(saved.tabs, config.servers) as SessionTab[]
    } catch {
      return []
    }
  })
  listen('session:update', (_event, items) => {
    if (!settings.current.restoreConnections) return
    try {
      const tabs = sessionState.normalizeSession(items, config.servers)
      writeFileAtomicSync(sessionFile(ctx), JSON.stringify({ configRoot: settings.configRoot, tabs }))
    } catch (error) {
      console.warn('Cannot save session:', (error as Error).message)
    }
  })
}

// "Edit with…": macOS application names for `open -a`, Windows executables
const MAC_APPS = ['Visual Studio Code', 'Cursor', 'Zed', 'Sublime Text', 'Nova', 'BBEdit', 'TextEdit']
const env = (key: string) => process.env[key] || ''

function windowsApps(): Array<[string, string[]]> {
  return [
    [
      'Visual Studio Code',
      [
        path.join(env('LOCALAPPDATA'), 'Programs/Microsoft VS Code/Code.exe'),
        path.join(env('ProgramFiles'), 'Microsoft VS Code/Code.exe'),
      ],
    ],
    ['Cursor', [path.join(env('LOCALAPPDATA'), 'Programs/cursor/Cursor.exe')]],
    [
      'Notepad++',
      [
        path.join(env('ProgramFiles'), 'Notepad++/notepad++.exe'),
        path.join(env('ProgramFiles(x86)'), 'Notepad++/notepad++.exe'),
      ],
    ],
    ['Sublime Text', [path.join(env('ProgramFiles'), 'Sublime Text/sublime_text.exe')]],
    ['Notepad', [path.join(env('SystemRoot'), 'System32/notepad.exe')]],
  ]
}

function installedApps(isWin: boolean) {
  if (!isWin) {
    const dirs = ['/Applications', '/System/Applications', path.join(os.homedir(), 'Applications')]
    return MAC_APPS.filter(app => dirs.some(dir => fs.existsSync(`${dir}/${app}.app`))).map(app => ({
      label: app,
      target: app,
    }))
  }
  return windowsApps()
    .map(([label, paths]) => ({ label, target: paths.find(p => fs.existsSync(p)) ?? '' }))
    .filter(app => app.target)
}

function registerApplication(ctx: AppContext): void {
  const { app, platform, t } = ctx
  handle('app:version', () => app.getVersion())
  handle('apps:list', () => installedApps(platform.isWin))
  handle('apps:pick', async () => {
    const r = await ctx.window.showOpenDialog(
      platform.isWin
        ? {
            defaultPath: env('ProgramFiles'),
            properties: ['openFile'],
            filters: [{ name: 'Applications', extensions: ['exe'] }],
          }
        : {
            defaultPath: '/Applications',
            properties: ['openFile'],
            filters: [{ name: 'Applications', extensions: ['app'] }],
          },
    )
    return r.filePaths[0]
  })
  // "Show in Finder" for a downloaded file: the path must resolve inside
  // Downloads, the home folder (save-as destinations), or a configured
  // download folder — never an arbitrary absolute path from the renderer.
  handle('files:reveal', file => {
    if (typeof file !== 'string' || file.length > 4096 || !path.isAbsolute(file)) throw new Error(t('dl.missing'))
    let real: string
    try {
      real = fs.realpathSync(file)
    } catch {
      throw new Error(t('dl.missing'))
    }
    const roots = [
      app.getPath('downloads'),
      os.homedir(),
      ...ctx.config.servers.map(server => server.downloadDir).filter(Boolean),
    ]
    const inside = roots.some(root => {
      try {
        const base = fs.realpathSync(String(root))
        return real === base || real.startsWith(base + path.sep)
      } catch {
        return false
      }
    })
    if (!inside) throw new Error(t('dl.missing'))
    shell.showItemInFolder(real)
  })
}

export function registerSettingsFeatures(ctx: AppContext, hooks: SettingsHooks): void {
  registerSettings(ctx, hooks)
  registerSession(ctx)
  registerApplication(ctx)
}
