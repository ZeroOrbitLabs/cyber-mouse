import { afterEach, describe, expect, it, vi } from 'vitest'
import { effect, isReactive } from 'vue'
import { createAppLock, type AppLockState } from '../../../src/renderer/src/features/security/app-lock'

/** Record every state a Vue effect (i.e. the lock-screen template) observes. */
const runners: Array<ReturnType<typeof effect>> = []
function observe(lock: ReturnType<typeof createAppLock>): AppLockState[] {
  const seen: AppLockState[] = []
  runners.push(
    effect(() => {
      seen.push({ locked: lock.state.locked, unlocking: lock.state.unlocking, failed: lock.state.failed })
    }),
  )
  return seen
}

describe('app lock', () => {
  afterEach(() => {
    vi.useRealTimers()
    for (const runner of runners.splice(0)) runner.effect.stop()
  })

  it('unlocks after a successful password/Touch ID prompt', async () => {
    const lock = createAppLock(async () => true)
    lock.state.locked = true
    await expect(lock.attempt()).resolves.toBe(true)
    expect(lock.state).toEqual({ locked: false, unlocking: false, failed: false })
  })

  it('keeps a visible failed state when the prompt is rejected', async () => {
    const lock = createAppLock(async () => {
      throw new Error('prompt failed')
    })
    lock.state.locked = true
    await expect(lock.attempt()).resolves.toBe(false)
    expect(lock.state).toEqual({ locked: true, unlocking: false, failed: true })
  })

  it('runs only one prompt for concurrent attempts', async () => {
    let release!: (ok: boolean) => void
    const unlock = vi.fn(() => new Promise<boolean>(resolve => (release = resolve)))
    const lock = createAppLock(unlock)
    const first = lock.attempt()
    const second = lock.attempt()
    expect(unlock).toHaveBeenCalledTimes(1)
    release(true)
    await expect(first).resolves.toBe(true)
    await expect(second).resolves.toBe(true)
  })

  it('fails visibly instead of hanging when the prompt never settles, then allows retry', async () => {
    vi.useFakeTimers()
    let calls = 0
    const lock = createAppLock(() => {
      calls++
      return calls === 1 ? new Promise<boolean>(() => {}) : Promise.resolve(true)
    }, 1_000)
    lock.state.locked = true
    const attempt = lock.attempt()
    expect(lock.state.unlocking).toBe(true)
    await vi.advanceTimersByTimeAsync(1_000)
    await expect(attempt).resolves.toBe(false)
    expect(lock.state).toEqual({ locked: true, unlocking: false, failed: true })
    await expect(lock.attempt()).resolves.toBe(true)
    expect(lock.state).toEqual({ locked: false, unlocking: false, failed: false })
  })

  // Regression (v2.5.5-2.5.7 hang): state was a raw object and App.vue wrapped
  // it in reactive() at the call site, so attempt()'s writes bypassed the
  // proxy and the template never re-rendered — stuck on "Unlocking…" even
  // after Touch ID succeeded. State must be reactive from createAppLock and
  // every transition must reach an observing effect.
  it('exposes reactive state whose success transition reaches observers', async () => {
    const lock = createAppLock(async () => true)
    expect(isReactive(lock.state)).toBe(true)
    const seen = observe(lock)
    lock.state.locked = true
    await expect(lock.attempt()).resolves.toBe(true)
    expect(seen).toContainEqual({ locked: true, unlocking: true, failed: false })
    expect(seen.at(-1)).toEqual({ locked: false, unlocking: false, failed: false })
  })

  it('failure transition reaches observers', async () => {
    const lock = createAppLock(async () => false)
    const seen = observe(lock)
    lock.state.locked = true
    await expect(lock.attempt()).resolves.toBe(false)
    expect(seen.at(-1)).toEqual({ locked: true, unlocking: false, failed: true })
  })

  it('timeout transition reaches observers instead of hanging on Unlocking', async () => {
    vi.useFakeTimers()
    const lock = createAppLock(() => new Promise<boolean>(() => {}), 1_000)
    const seen = observe(lock)
    lock.state.locked = true
    const attempt = lock.attempt()
    expect(seen.at(-1)).toEqual({ locked: true, unlocking: true, failed: false })
    await vi.advanceTimersByTimeAsync(1_000)
    await expect(attempt).resolves.toBe(false)
    expect(seen.at(-1)).toEqual({ locked: true, unlocking: false, failed: true })
  })
})
