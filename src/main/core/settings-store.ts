// Preferences of this computer, kept in userData/settings.json (never in the shared configuration folder).
import fs from 'node:fs'
import path from 'node:path'
import {
  DEFAULT_SETTINGS,
  MAX_SCROLLBACK,
  MIN_SCROLLBACK,
  type LaunchPreferences,
  type Settings,
  type SettingsPatch,
} from '@shared/settings/types'
import { quarantineFile, writeFileAtomicSync } from './atomic-file'
import { isLanguage } from './i18n'

const MIN_FONT = 9
const MAX_FONT = 32
const MAX_SERVER_LAUNCH = 1000

/** An action reference: an id, '' (the general setting) or 'none' — never control characters. */
const isActionRef = (value: unknown): value is string =>
  typeof value === 'string' && value.length <= 100 && ![...value].some(c => c.charCodeAt(0) < 0x20)

const inRange = (value: unknown, min: number, max: number): value is number =>
  Number.isInteger(value) && (value as number) >= min && (value as number) <= max

function launchOf(value: Partial<LaunchPreferences>): LaunchPreferences {
  return {
    autoTerminal: value.autoTerminal === true,
    startAction: isActionRef(value.startAction) ? value.startAction : '',
    termAction: isActionRef(value.termAction) ? value.termAction : '',
    termLog: value.termLog === true,
    agentForward: value.agentForward === true,
  }
}

/** A folder typed in the settings: an absolute path without control characters, or '' for the default one. */
export const isFolderPath = (value: unknown): value is string =>
  typeof value === 'string' &&
  value.length <= 1024 &&
  ![...value].some(c => c.charCodeAt(0) < 0x20) &&
  (!value.trim() || path.isAbsolute(value.trim()))

/** Per server: { [serverId]: preferences }, null removes; empty preferences are not kept. */
function mergeServerLaunch(
  current: Record<string, LaunchPreferences>,
  patch: Record<string, LaunchPreferences | null>,
): Record<string, LaunchPreferences> {
  const all = new Map(Object.entries(current))
  for (const [id, value] of Object.entries(patch).slice(0, MAX_SERVER_LAUNCH)) {
    if (!id || !isActionRef(id)) continue
    const one = value ? launchOf(value) : null
    if (one && Object.values(one).some(Boolean)) all.set(id, one)
    else all.delete(id)
  }
  return Object.fromEntries(all)
}

/** defaultEditor: 'internal', 'system', an application name, or an absolute app path. */
export function isValidDefaultEditor(value: unknown): value is string {
  if (typeof value !== 'string') return false
  const editor = value.trim()
  if (!editor || editor.length > 512) return false
  if ([...editor].some(c => c.charCodeAt(0) < 0x20)) return false
  if (/[;&|$`\\]/.test(editor)) return false
  if (editor === 'internal' || editor === 'system') return true
  if (path.isAbsolute(editor)) return true
  return /^[\w .+\-()]+$/.test(editor)
}

const BOOLEAN_KEYS = [
  'editorWrap',
  'editorMinimap',
  'restoreConnections',
  'showLocalPane',
  'autoTerminal',
  'termLog',
  'termPredictiveEcho',
  'notifyLongTasks',
  'biometricLock',
  'strictPostQuantumKex',
  'keepPassphrasesAfterSleep',
  'autoDownload',
] as const

export class SettingsStore {
  private value: Settings = { ...DEFAULT_SETTINGS }
  /** settings.json exists but cannot be read: preserved, defaults never written over it */
  loadError: Error | null = null

  constructor(
    private readonly userData: string,
    private readonly isMas: boolean,
  ) {}

  get current(): Settings {
    return this.value
  }

  get file(): string {
    return path.join(this.userData, 'settings.json')
  }

  /** The folder of the servers, groups, actions and paths: a custom one, or userData. */
  get configRoot(): string {
    return this.value.configPath.trim() || this.userData
  }

  /** The folder of the terminal logs: the one chosen in the settings, or userData/terminal-logs. */
  get termLogRoot(): string {
    return (!this.isMas && this.value.termLogDir.trim()) || path.join(this.userData, 'terminal-logs')
  }

  /** Is the SSH agent of this computer forwarded to this server? */
  forwardsAgentTo(serverId: string | undefined): boolean {
    return !!serverId && this.value.serverLaunch[serverId]?.agentForward === true
  }

  /** Are the SSH terminals of this server written to a log file? */
  logsTerminalsOf(serverId: string): boolean {
    return this.value.termLog || this.value.serverLaunch[serverId]?.termLog === true
  }

  /** The custom configuration folder is on a volume that is not there (an external disk, a network share). */
  checkConfigRoot(unavailableMessage: string): void {
    if (this.value.configPath && !fs.existsSync(this.value.configPath)) throw new Error(unavailableMessage)
  }

  load(systemLanguage: string): Settings {
    this.value = { ...DEFAULT_SETTINGS, lang: isLanguage(systemLanguage) ? systemLanguage : 'en', serverLaunch: {} }
    this.loadError = null
    let raw: unknown
    try {
      raw = JSON.parse(fs.readFileSync(this.file, 'utf8'))
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
        // corrupt settings must not silently reset security preferences
        // (biometricLock, strictPostQuantumKex, configPath) by being
        // overwritten with defaults: preserve the file, report, and only
        // quarantine it when the user explicitly saves new settings.
        this.loadError = error as Error
        console.error('Settings file is corrupt and was preserved untouched:', this.file, error)
      }
    }
    if (raw && typeof raw === 'object' && !Array.isArray(raw)) this.sanitize(raw as Record<string, unknown>)
    else if (raw !== undefined) {
      this.loadError = new Error('settings.json has an invalid shape')
      console.error('Settings file has an invalid shape and was preserved untouched:', this.file)
    }
    if (this.isMas) Object.assign(this.value, { configPath: '', autoDownload: false, termLogDir: '' })
    this.value.keepPassphrasesAfterSleep = true
    if (!isValidDefaultEditor(this.value.defaultEditor)) this.value.defaultEditor = 'internal'
    this.migrateEditor()
    return this.value
  }

  /** Only known, correctly typed fields are taken from the file. */
  private sanitize(raw: Record<string, unknown>): void {
    const s = this.value
    if (isLanguage(raw.lang)) s.lang = raw.lang
    if (typeof raw.theme === 'string' && raw.theme.length <= 64) s.theme = raw.theme
    if (isFolderPath(raw.configPath)) s.configPath = raw.configPath.trim()
    if (isValidDefaultEditor(raw.defaultEditor)) s.defaultEditor = raw.defaultEditor.trim()
    for (const key of BOOLEAN_KEYS) if (typeof raw[key] === 'boolean') s[key] = raw[key] as never
    this.sanitizeNumbers(raw)
    if (isFolderPath(raw.termLogDir)) s.termLogDir = raw.termLogDir.trim()
    this.sanitizeLaunch(raw)
  }

  private sanitizeLaunch(raw: Record<string, unknown>): void {
    const s = this.value
    if (isActionRef(raw.startAction)) s.startAction = raw.startAction
    if (isActionRef(raw.termAction)) s.termAction = raw.termAction
    if (raw.serverLaunch && typeof raw.serverLaunch === 'object' && !Array.isArray(raw.serverLaunch))
      s.serverLaunch = mergeServerLaunch({}, raw.serverLaunch as Record<string, LaunchPreferences | null>)
    if (typeof raw.lastVersion === 'string') s.lastVersion = raw.lastVersion.slice(0, 64)
    if (typeof raw.installedOn === 'string') s.installedOn = raw.installedOn.slice(0, 64)
    if (typeof raw.editorMigrated === 'boolean') s.editorMigrated = raw.editorMigrated
  }

  private sanitizeNumbers(raw: Record<string, unknown>): void {
    const s = this.value
    if (inRange(raw.editorFontSize, MIN_FONT, MAX_FONT)) s.editorFontSize = raw.editorFontSize
    if (inRange(raw.maxTransfers, 1, 10)) s.maxTransfers = raw.maxTransfers
    if (inRange(raw.termScrollback, MIN_SCROLLBACK, MAX_SCROLLBACK)) s.termScrollback = raw.termScrollback
  }

  /** 1.13: files open in the built-in editor, except for people who had picked an application of their own. */
  private migrateEditor(): void {
    if (this.value.editorMigrated) return
    if (this.value.defaultEditor === 'system') this.value.defaultEditor = 'internal'
    this.value.editorMigrated = true
    if (fs.existsSync(this.file) && !this.loadError) this.trySave()
  }

  save(): void {
    if (this.loadError && fs.existsSync(this.file)) {
      const quarantined = quarantineFile(this.file)
      console.error(`Corrupt settings preserved at ${quarantined} before saving new settings`)
      this.loadError = null
    }
    writeFileAtomicSync(this.file, JSON.stringify(this.value, null, 2))
  }

  trySave(): void {
    try {
      this.save()
    } catch (error) {
      console.error('Unable to save the settings:', error)
    }
  }

  /** A deep copy for rollback when a settings change fails partway. */
  snapshot(): Settings {
    return JSON.parse(JSON.stringify(this.value)) as Settings
  }

  restore(snapshot: Settings): void {
    this.value = JSON.parse(JSON.stringify(snapshot)) as Settings
  }

  /** Drops per-server launch preferences of a deleted server. */
  forgetServer(serverId: string): boolean {
    if (!(serverId in this.value.serverLaunch)) return false
    const next = { ...this.value.serverLaunch }
    Reflect.deleteProperty(next, serverId)
    this.value.serverLaunch = next
    return true
  }

  /** Remaps serverLaunch keys after legacy id remapping. */
  remapServerIds(remapped: Map<string, string>): boolean {
    let changed = false
    const next: Record<string, LaunchPreferences> = {}
    for (const [id, prefs] of Object.entries(this.value.serverLaunch)) {
      const mapped = remapped.get(id)
      if (mapped) changed = true
      next[mapped ?? id] = prefs
    }
    if (changed) this.value.serverLaunch = next
    return changed
  }

  assign(values: Partial<Settings>): void {
    Object.assign(this.value, values)
  }

  /** Applies the valid fields of a patch; the configuration folder is handled by the caller. */
  applyPatch(patch: SettingsPatch): void {
    const s = this.value
    if (isLanguage(patch.lang)) s.lang = patch.lang
    if (typeof patch.theme === 'string' && patch.theme.length <= 64) s.theme = patch.theme
    if (patch.defaultEditor !== undefined) {
      if (!isValidDefaultEditor(patch.defaultEditor)) throw new Error('invalid_default_editor')
      s.defaultEditor = patch.defaultEditor.trim()
    }
    this.applyBooleans(patch)
    if (inRange(patch.editorFontSize, MIN_FONT, MAX_FONT)) s.editorFontSize = patch.editorFontSize
    if (inRange(patch.maxTransfers, 1, 10)) s.maxTransfers = patch.maxTransfers
    if (inRange(patch.termScrollback, MIN_SCROLLBACK, MAX_SCROLLBACK)) s.termScrollback = patch.termScrollback
    // the Mac App Store edition writes its logs in its container
    if (isFolderPath(patch.termLogDir) && !this.isMas) s.termLogDir = patch.termLogDir.trim()
    this.applyLaunch(patch)
  }

  /** What happens when a server opens: the terminal, an action at connection, an action in each new terminal. */
  private applyLaunch(patch: SettingsPatch): void {
    const s = this.value
    for (const key of ['startAction', 'termAction'] as const)
      if (isActionRef(patch[key]) && patch[key] !== 'none') s[key] = patch[key]
    if (patch.serverLaunch && typeof patch.serverLaunch === 'object')
      s.serverLaunch = mergeServerLaunch(s.serverLaunch || {}, patch.serverLaunch)
  }

  private applyBooleans(patch: SettingsPatch): void {
    const keys = [
      'editorWrap',
      'editorMinimap',
      'restoreConnections',
      'showLocalPane',
      'autoTerminal',
      'termLog',
      'termPredictiveEcho',
      'notifyLongTasks',
      'biometricLock',
      'strictPostQuantumKex',
      'keepPassphrasesAfterSleep',
    ] as const
    for (const key of keys) if (typeof patch[key] === 'boolean') this.value[key] = patch[key]
    if (typeof patch.autoDownload === 'boolean' && !this.isMas) this.value.autoDownload = patch.autoDownload
  }
}
