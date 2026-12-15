// The slow-network accelerator options: off means today's defaults, on means
// compression, fast AEAD ciphers and patient keepalives.
import { describe, expect, it } from 'vitest'
import { slowNetworkOptions } from '../../../src/main/core/ssh-connector'

describe('slowNetworkOptions', () => {
  it('off: the previous defaults, no algorithm restriction', () => {
    const options = slowNetworkOptions(false)
    expect(options.keepaliveInterval).toBe(15000)
    expect(options.readyTimeout).toBe(15000)
    expect(options.algorithms).toBeUndefined()
  })

  it('on: no compression (breaks ssh2 after auth), fast ciphers, patient keepalives', () => {
    const options = slowNetworkOptions(true)
    expect(options.algorithms?.compress).toEqual(['zlib', 'none'])
    expect(options.algorithms?.kex[0]).toBe('curve25519-sha256')
    expect(options.algorithms?.cipher[0]).toBe('chacha20-poly1305@openssh.com')
    expect(options.keepaliveInterval).toBeLessThan(15000)
    expect(options.keepaliveInterval * options.keepaliveCountMax).toBeGreaterThan(45000)
    expect(options.readyTimeout).toBeGreaterThan(15000)
  })
})

import { formatFingerprint, hostKeyDecision } from '../../../src/main/core/ssh-connector'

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
