// Host-key confirmation in the SSH connector.
import { describe, expect, it } from 'vitest'
import { formatFingerprint, hostKeyDecision, standardConnectOptions } from '../../../src/main/core/ssh-connector'

describe('host key confirmation', () => {
  it('first sight asks, known passes, changed is refused', () => {
    expect(hostKeyDecision(undefined, 'ab12')).toBe('new')
    expect(hostKeyDecision('ab12', 'ab12')).toBe('known')
    expect(hostKeyDecision('ab12', 'cd34')).toBe('changed')
  })
  it('formats the fingerprint for comparison', () => {
    expect(formatFingerprint('abcdef012345')).toBe('SHA256:q83vASNF')
  })
})

describe('standard connect options', () => {
  it('known host: keepalive 15s, countMax 3, readyTimeout 15s, no algorithms', () => {
    const options = standardConnectOptions('ab12')
    expect(options).toEqual({ keepaliveInterval: 15000, keepaliveCountMax: 3, readyTimeout: 15000 })
    expect(options).not.toHaveProperty('algorithms')
  })
  it('first connect: longer readyTimeout for the fingerprint prompt', () => {
    expect(standardConnectOptions(undefined).readyTimeout).toBe(120000)
  })
})
