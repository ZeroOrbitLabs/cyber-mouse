import { describe, expect, it, vi } from 'vitest'
import { createAppLock } from '../../../src/renderer/src/features/security/app-lock'

describe('app lock', () => {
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
})
