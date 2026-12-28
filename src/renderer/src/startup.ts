// What the interface loads when it starts: settings first (language, theme), then the lists of the sidebar.
// While the biometric lock is engaged the main process refuses the list
// channels (app_locked), so loading them at startup only produced an empty
// sidebar that stayed empty after a successful unlock. With the lock on,
// the lists and the after-load steps are deferred until unlock succeeds;
// App.vue calls finishStartupAfterUnlock() then.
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

let listsPromise: Promise<void> | null = null

function loadLists(): Promise<void> {
  // concurrent unlock callers share one load; a failure clears the slot so
  // a later retry can load again instead of keeping a silently empty list
  listsPromise ??= (async () => {
    await Promise.all([loadAppVersion(), useServers().load(), useSavedPaths().load()])
    for (const step of afterLoad) {
      try {
        await step()
      } catch (error) {
        toastError(error)
      }
    }
  })().catch(error => {
    listsPromise = null
    throw error
  })
  return listsPromise
}

/** After a successful unlock: load everything the lock kept back. A failure
 *  is shown, never swallowed into a silently empty server list. */
export async function finishStartupAfterUnlock(): Promise<void> {
  try {
    await loadLists()
  } catch (error) {
    toastError(error)
  }
}

export async function startApplication(): Promise<void> {
  try {
    const settings = useSettings()
    await settings.load()
    if (settings.settings.biometricLock) {
      // locked: only the version channel is allowed; lists wait for unlock
      await loadAppVersion().catch(() => {})
      return
    }
    await loadLists()
  } catch (error) {
    toastError(error)
  }
}
