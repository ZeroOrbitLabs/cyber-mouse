// What the interface loads when it starts: settings first (language, theme), then the lists of the sidebar.
import { useClientImport } from './features/client-import/client-import'
import { useSavedPaths } from './features/explorer/saved-paths-store'
import { useServers } from './features/servers/servers-store'
import { useSettings } from './features/settings/settings-store'
import { loadAppVersion } from './layout/brand'
import { toastError } from './ui/toast'

/** steps that run once the lists are loaded (restore the session, What's new) */
const afterLoad: Array<() => Promise<void> | void> = []

export function onStarted(step: () => Promise<void> | void): void {
  afterLoad.push(step)
}

export async function startApplication(): Promise<void> {
  try {
    await useSettings().load()
    await Promise.all([
      loadAppVersion(),
      useServers().load(),
      useSavedPaths().load(),
    ])
    void useClientImport().scan()
    for (const step of afterLoad) await step()
  } catch (error) {
    toastError(error)
  }
}
