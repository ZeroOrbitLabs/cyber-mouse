import { afterEach, describe, expect, it, vi } from 'vitest'

vi.mock('electron', () => ({
  systemPreferences: { canPromptTouchID: () => false, promptTouchID: vi.fn() },
}))

import { singleFlight, withTimeout } from '../../../src/main/core/biometric'

describe('biometric prompt bounds', () => {
  afterEach(() => {
    vi.useRealTimers()
  })

  it('withTimeout resolves false when the prompt never settles', async () => {
    vi.useFakeTimers()
    const result = withTimeout(new Promise<boolean>(() => {}), 1_000)
    await vi.advanceTimersByTimeAsync(1_000)
    await expect(result).resolves.toBe(false)
  })

  it('withTimeout passes through a prompt that settles in time', async () => {
    vi.useFakeTimers()
    await expect(withTimeout(Promise.resolve(true), 1_000)).resolves.toBe(true)
    await expect(withTimeout(Promise.reject(new Error('denied')), 1_000)).resolves.toBe(false)
  })

  it('singleFlight shares one prompt and frees the slot after a timeout', async () => {
    vi.useFakeTimers()
    const run = vi.fn(() => new Promise<boolean>(() => {}))
    const first = singleFlight(run, 1_000)
    const second = singleFlight(run, 1_000)
    expect(run).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(1_000)
    await expect(first).resolves.toBe(false)
    await expect(second).resolves.toBe(false)
    // the timed-out prompt must not block a retry
    const retry = vi.fn(async () => true)
    await expect(singleFlight(retry, 1_000)).resolves.toBe(true)
    expect(retry).toHaveBeenCalledTimes(1)
  })

  it('singleFlight resolves false when the prompt throws', async () => {
    await expect(
      singleFlight(async () => {
        throw new Error('prompt failed')
      }, 1_000),
    ).resolves.toBe(false)
  })
})
