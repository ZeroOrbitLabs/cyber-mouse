// What happens when a server opens: open a terminal and/or log its terminals.
// Per server (settings.serverLaunch[id]); quick actions were removed in 2.5.15.
import type { LaunchPreferences } from '@shared/settings/types'
import type { PublicServer } from '@shared/servers/types'
import { toastError } from '../../ui/toast'
import { isShell } from '../servers/server-labels'
import { useSettings } from '../settings/settings-store'

export const launchPrefs = (serverId: string): Partial<LaunchPreferences> =>
  useSettings().settings.serverLaunch[serverId] ?? {}

export const autoTerminal = (server: PublicServer): boolean =>
  isShell(server) && (useSettings().settings.autoTerminal || !!launchPrefs(server.id).autoTerminal)

export const logsTerminals = (server: PublicServer): boolean =>
  isShell(server) && (useSettings().settings.termLog || !!launchPrefs(server.id).termLog)

export async function saveLaunchPrefs(serverId: string | undefined, prefs: Partial<LaunchPreferences>): Promise<void> {
  if (!serverId) return
  const value = {
    autoTerminal: !!prefs.autoTerminal,
    startAction: '',
    termAction: '',
    termLog: !!prefs.termLog,
    agentForward: !!prefs.agentForward,
  }
  await useSettings()
    .update({ serverLaunch: { [serverId]: value } })
    .catch(toastError)
}
