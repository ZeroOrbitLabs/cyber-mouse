// App-lock state machine: one unlock attempt at a time, failures stay
// visible with a retry instead of leaving a blank locked page.
export interface AppLockState {
  locked: boolean
  unlocking: boolean
  failed: boolean
}

export function createAppLock(unlock: () => Promise<boolean>) {
  const state: AppLockState = { locked: false, unlocking: false, failed: false }
  let pending: Promise<boolean> | null = null

  async function attempt(): Promise<boolean> {
    if (pending) return pending
    state.unlocking = true
    state.failed = false
    pending = (async () => {
      try {
        const ok = await unlock()
        state.locked = !ok
        state.failed = !ok
        return ok
      } catch {
        state.locked = true
        state.failed = true
        return false
      } finally {
        state.unlocking = false
        pending = null
      }
    })()
    return pending
  }

  return { state, attempt }
}
