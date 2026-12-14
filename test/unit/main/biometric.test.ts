import { afterEach, describe, expect, it, vi } from 'vitest'

vi.mock('electron', () => ({
  app: { getAppPath: () => '/nonexistent' },
  systemPreferences: { canPromptTouchID: () => false, promptTouchID: vi.fn() },
}))

import { authHelperExitDecision, runAuthHelper, singleFlight, withTimeout } from '../../../src/main/core/biometric'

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

describe('auth helper exit mapping', () => {
  it('authenticated and unavailable pass; cancel/fail/kill deny', () => {
    expect(authHelperExitDecision(0)).toBe(true)
    expect(authHelperExitDecision(2)).toBe(true)
    expect(authHelperExitDecision(1)).toBe(false)
    expect(authHelperExitDecision(3)).toBe(false)
    expect(authHelperExitDecision(null)).toBe(false)
  })

  it('runAuthHelper resolves from the helper exit code', async () => {
    await expect(runAuthHelper(process.execPath, 'x', 5_000)).resolves.toBe(false)
  })

  it('runAuthHelper kills a stuck helper at the timeout and denies', async () => {
    const started = Date.now()
    // node with an unknown flag exits fast; use a sleeping script instead
    const { writeFileSync, mkdtempSync } = await import('node:fs')
    const { tmpdir } = await import('node:os')
    const { join } = await import('node:path')
    const dir = mkdtempSync(join(tmpdir(), 'auth-helper-'))
    const script = join(dir, 'stuck.sh')
    writeFileSync(script, '#!/bin/sh\nsleep 30\n', { mode: 0o755 })
    await expect(runAuthHelper(script, 'Unlock', 300)).resolves.toBe(false)
    expect(Date.now() - started).toBeLessThan(5_000)
  })
})
