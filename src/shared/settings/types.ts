// Preferences of this computer (userData/settings.json).

export type ThemeId =
  | 'system'
  | 'light'
  | 'lavender'
  | 'sand'
  | 'mint'
  | 'rose'
  | 'peach'
  | 'dark'
  | 'nebula'
  | 'midnight'
  | 'dracula'
  | 'forest'
  | 'sunset'
  | 'ocean'
  | 'nord'
  | 'solarized'
  | 'mono'
  | 'catppuccin'
  | 'gruvbox'
  | 'tokyonight'
  | 'onedark'
  | 'ayu'
  | 'synthwave'
  | 'matrix'
  | 'paper'

/** What happens when a server opens: '' follows the general setting, 'none' does nothing. */
export interface LaunchPreferences {
  autoTerminal: boolean
  startAction: string
  termAction: string
  /** its SSH terminals are written to a log file (the general setting may already do it for every server) */
  termLog?: boolean
  /** the SSH agent of this computer is forwarded to the server (ssh -A); a choice of this computer, never shared */
  agentForward?: boolean
}

export interface Settings {
  lang: string
  theme: ThemeId | string
  configPath: string
  defaultEditor: string
  editorWrap: boolean
  editorMinimap: boolean
  editorFontSize: number
  autoDownload: boolean
  restoreConnections: boolean
  showLocalPane: boolean
  maxTransfers: number
  autoTerminal: boolean
  startAction: string
  termAction: string
  /** the lines a terminal keeps for scrolling back and searching */
  termScrollback: number
  /** every SSH terminal is written to a log file */
  termLog: boolean
  /** the folder of the terminal logs; empty: <userData>/terminal-logs */
  termLogDir: string
  /** predictive echo in SSH terminals: typed characters show at once on slow links, checked against the echo */
  termPredictiveEcho: boolean
  /** a system notification when a long task ends while the app is in the background */
  notifyLongTasks: boolean
  /** slow-network accelerator: SSH compression, fast ciphers, patient keepalives (next connections) */
  slowNetwork: boolean
  /** require Touch ID to unlock the app at launch (macOS with Touch ID) */
  biometricLock: boolean
  /** reload remembered key passphrases after sleep/screen lock instead of asking again */
  keepPassphrasesAfterSleep: boolean
  serverLaunch: Record<string, LaunchPreferences>
  lastVersion?: string
  installedOn?: string
  editorMigrated?: boolean
}

export type SettingsPatch = Partial<Omit<Settings, 'serverLaunch'>> & {
  serverLaunch?: Record<string, LaunchPreferences | null>
  copyConfigOnChange?: boolean
}

export const DEFAULT_SETTINGS: Settings = {
  lang: 'en',
  theme: 'dracula',
  configPath: '',
  defaultEditor: 'internal',
  editorWrap: false,
  editorMinimap: true,
  editorFontSize: 13,
  autoDownload: false,
  restoreConnections: false,
  showLocalPane: false,
  maxTransfers: 2,
  autoTerminal: false,
  startAction: '',
  termAction: '',
  termScrollback: 10000,
  termLog: false,
  termLogDir: '',
  termPredictiveEcho: true,
  notifyLongTasks: true,
  slowNetwork: false,
  biometricLock: false,
  keepPassphrasesAfterSleep: false,
  serverLaunch: {},
}

export const MIN_SCROLLBACK = 1000
export const MAX_SCROLLBACK = 100000

/** Light themes; the others are dark (native dialogs, scroll bars, form controls). */
export const LIGHT_THEMES: readonly string[] = ['light', 'lavender', 'sand', 'mint', 'rose', 'peach', 'paper']

/** A tab restored at launch: the server, its terminal, the folders of its explorers. */
export interface SessionTab {
  serverId: string
  terminal: boolean
  paths: string[]
}

export interface ConfigStatus {
  path: string
  hasConfig: boolean
}

export interface ExternalApp {
  label: string
  target: string
}

export interface ChangelogEntry {
  version: string
  date: string
  notes: string[]
}

export interface Changelog {
  entries: ChangelogEntry[]
  current: string
  installedOn: string
  today: string
  show: boolean
}

export interface UpdateState {
  state: 'current' | 'available' | 'downloading' | 'ready' | 'error' | string
  version?: string
  percent?: number
  installOnQuit?: boolean
  [key: string]: unknown
}
