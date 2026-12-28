// Regression: with the biometric lock on, startup must not load the server
// list while locked (main refuses it with app_locked and the sidebar stayed
// empty after unlock); the lists load once unlock succeeds.
import { beforeEach, describe, expect, it, vi } from 'vitest'

const serversLoad = vi.fn(async () => {})
const savedPathsLoad = vi.fn(async () => {})
const settingsLoad = vi.fn(async () => {})
const toastError = vi.fn()
let biometricLock = true

vi.mock('../../../src/renderer/src/features/servers/servers-store', () => ({
  useServers: () => ({ load: serversLoad }),
}))
vi.mock('../../../src/renderer/src/features/explorer/saved-paths-store', () => ({
  useSavedPaths: () => ({ load: savedPathsLoad }),
}))
vi.mock('../../../src/renderer/src/features/settings/settings-store', () => ({
  useSettings: () => ({ load: settingsLoad, settings: { biometricLock } }),
}))
vi.mock('../../../src/renderer/src/layout/brand', () => ({ loadAppVersion: async () => {} }))
vi.mock('../../../src/renderer/src/ui/toast', () => ({ toastError }))

async function freshStartup() {
  vi.resetModules()
  return import('../../../src/renderer/src/startup')
}

describe('startup with biometric lock', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    biometricLock = true
  })

  it('defers the server list while locked, then loads it after unlock', async () => {
    const { startApplication, finishStartupAfterUnlock } = await freshStartup()
    await startApplication()
    expect(serversLoad).not.toHaveBeenCalled()
    expect(savedPathsLoad).not.toHaveBeenCalled()

    await finishStartupAfterUnlock()
    expect(serversLoad).toHaveBeenCalledTimes(1)
    expect(savedPathsLoad).toHaveBeenCalledTimes(1)

    // a second unlock (retry path) must not reload
    await finishStartupAfterUnlock()
    expect(serversLoad).toHaveBeenCalledTimes(1)
  })

  it('loads immediately when the lock is off', async () => {
    biometricLock = false
    const { startApplication } = await freshStartup()
    await startApplication()
    expect(serversLoad).toHaveBeenCalledTimes(1)
  })

  it('shares one load between concurrent unlock callers', async () => {
    const { startApplication, finishStartupAfterUnlock } = await freshStartup()
    await startApplication()
    await Promise.all([finishStartupAfterUnlock(), finishStartupAfterUnlock()])
    expect(serversLoad).toHaveBeenCalledTimes(1)
  })

  it('shows a load failure after unlock instead of a silent empty list', async () => {
    serversLoad.mockRejectedValueOnce(new Error('store unreadable'))
    const { startApplication, finishStartupAfterUnlock } = await freshStartup()
    await startApplication()
    await finishStartupAfterUnlock()
    expect(toastError).toHaveBeenCalledTimes(1)
  })
})
