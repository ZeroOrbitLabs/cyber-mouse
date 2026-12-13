import { describe, it } from 'vitest'
import assert from 'node:assert/strict'
import { fixSwappedAddress } from '../../../src/shared/servers/address'

describe('fixSwappedAddress', () => {
  it('swaps host/login when the login is an IP and the host is a login name', () => {
    assert.deepStrictEqual(fixSwappedAddress('admin', '100.64.0.2'), { host: '100.64.0.2', user: 'admin' })
  })
  it('parses user@host typed into the host field', () => {
    assert.deepStrictEqual(fixSwappedAddress('admin@100.64.0.2', ''), { host: '100.64.0.2', user: 'admin' })
    assert.deepStrictEqual(fixSwappedAddress('admin@100.64.0.2', '100.64.0.2'), {
      host: '100.64.0.2',
      user: 'admin',
    })
  })
  it('leaves correct addresses untouched', () => {
    assert.deepStrictEqual(fixSwappedAddress('100.64.0.2', 'admin'), { host: '100.64.0.2', user: 'admin' })
    assert.deepStrictEqual(fixSwappedAddress('example.com', 'root'), { host: 'example.com', user: 'root' })
    assert.deepStrictEqual(fixSwappedAddress('nas', 'john.doe'), { host: 'nas', user: 'john.doe' })
  })
})
