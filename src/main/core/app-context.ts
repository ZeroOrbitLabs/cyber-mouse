// What every feature of the main process receives: the services, the configuration and the open connections.
import type { App } from 'electron'
import type { AppLock } from './app-lock'
import type { ConfigState } from './config-state'
import type { HostKeyPins } from './hostkey-pins'
import type { CodecSource } from './json-store'
import type { DbLogins } from '../features/databases/logins'
import type { LogFavorites } from '../features/logs/ipc'
import type { ConnectionRegistry } from './connections'
import type { WorkspaceExtension } from './extension'
import type { Translate } from './i18n'
import type { ServerDirectory } from './server-directory'
import type { SettingsStore } from './settings-store'
import type { SshConnector } from './ssh-connector'
import type { WindowHost } from './window-host'

export interface Platform {
  isMac: boolean
  isWin: boolean
  /** the sandboxed Mac App Store edition */
  isMas: boolean
}

export interface AppContext {
  app: App
  platform: Platform
  window: WindowHost
  settings: SettingsStore
  config: ConfigState
  servers: ServerDirectory
  connections: ConnectionRegistry
  ssh: SshConnector
  extension: WorkspaceExtension
  t: Translate
  /** sealing codec for configuration stores (null: legacy plaintext, banner shown) */
  codec: CodecSource
  /** trusted host-key fingerprints, local to this machine */
  hostKeyPins: HostKeyPins
  /** biometric app lock, enforced in the main process */
  lock: AppLock
  /** saved database logins (sealed, in the configuration folder) */
  dbLogins: DbLogins
  logFavorites: LogFavorites
  userData: string
}

/** A feature registers its IPC handlers; it may return what other features need from it. */
export type Feature<T = void> = (context: AppContext) => T
