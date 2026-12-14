// App-lock state machine: one unlock attempt at a time, failures stay
// visible with a retry instead of leaving a blank locked page. A hard
// renderer-side timeout guarantees "Unlocking…" can never hang forever,
// even if the main-process prompt or IPC never settles: the attempt fails
// visibly and the owner can retry. A late success from a timed-out attempt
// is ignored so it cannot flip the state behind the retry button.
//
// The state MUST be created reactive here, inside createAppLock: attempt()
// writes through this same object, so every transition (unlocking, success,
// failure, timeout) notifies Vue effects/rendering. Wrapping the raw object
// in reactive() at the call site instead left attempt()'s writes invisible
// to the UI — the lock screen stayed on "Unlocking…" forever (v2.5.5-2.5.7).
import { reactive } from 'vue'

export interface AppLockState {
  locked: boolean
  unlocking: boolean
  failed: boolean
}

/** Above the main-process auth bound (60s prompt + kill grace). */
export const UNLOCK_TIMEOUT_MS = 75_000

export function createAppLock(unlock: () => Promise<boolean>, timeoutMs: number = UNLOCK_TIMEOUT_MS) {
  const state = reactive<AppLockState>({ locked: false, unlocking: false, failed: false })
  let pending: Promise<boolean> | null = null
  let generation = 0

  async function attempt(): Promise<boolean> {
    if (pending) return pending
    const mine = ++generation
    state.unlocking = true
    state.failed = false
    pending = (async () => {
      let timer: ReturnType<typeof setTimeout> | undefined
      try {
        const ok = await Promise.race([
          unlock(),
          new Promise<boolean>(resolve => {
            timer = setTimeout(() => resolve(false), timeoutMs)
          }),
        ])
        if (mine === generation) {
          state.locked = !ok
          state.failed = !ok
        }
        return ok
      } catch {
        if (mine === generation) {
          state.locked = true
          state.failed = true
        }
        return false
      } finally {
        clearTimeout(timer)
        if (mine === generation) {
          state.unlocking = false
          pending = null
        }
      }
    })()
    return pending
  }

  return { state, attempt }
}
