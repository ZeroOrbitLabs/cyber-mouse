// Every feature adds what it brings to the shell (tabs, sidebar tools, settings pages, hooks of the server list).
import { api } from '../services/api'
import { toast } from '../ui/toast'
import { registerCertificates } from './certificates'
import { registerDashboard } from './dashboard'
import { registerDatabases } from './databases'
import { registerDocker } from './docker'
import { registerKube } from './kube'
import { registerLogs } from './logs'
import { registerProcesses } from './processes'
import { registerSavedPaths } from './saved-paths'
import { registerSchedules } from './schedules'
import { registerServices } from './services'
import { registerSshKeys } from './ssh-keys'
import { registerServerEditor } from './server-editor'
import { registerServerTab } from './server-tab'
import { registerServerViews } from './server-views'
import { registerSync } from './sync'
import { registerTerminal } from './terminal'
import { registerTunnels } from './tunnels'
import { registerTransferConflicts } from './transfers/conflict'
import { openSettings } from './settings/open-settings'
import { registerShortcutsHelp } from './shortcuts'
import { installShortcuts, onShortcut } from './shortcuts/keyboard'
import { installTabShortcuts } from './tabs/tab-shortcuts'

export function registerFeatures(): void {
  api.on('toast', (message, error, ms) => toast(message, error, ms))
  api.on('app:open-settings', () => void openSettings())
  registerTransferConflicts()
  installShortcuts()
  installTabShortcuts()
  onShortcut(['settings'], () => void openSettings())
  registerServerEditor()
  registerServerTab()
  registerServerViews()
  registerTerminal()
  registerShortcutsHelp()
  registerDashboard()
  registerProcesses()
  registerServices()
  registerSchedules()
  registerLogs()
  registerDocker()
  registerKube()
  registerDatabases()
  registerCertificates()
  registerSshKeys()
  registerSavedPaths()
  registerSync()
  registerTunnels()
}
