import { describe, expect, it } from 'vitest'
import { createLocalExtension } from '../../../src/main/core/local-extension'

describe('local-only extension (2.5.15 removals)', () => {
  it('owns nothing and supplies no cloud credentials', async () => {
    const ext = createLocalExtension()
    expect(ext.owns('any')).toBe(false)
    await expect(ext.connectionAuth({} as never)).resolves.toBeNull()
    expect(ext.servers()).toEqual([])
    expect(ext.groups()).toEqual([])
  })

  it('refuses bastion/cloud connections instead of connecting directly', async () => {
    const ext = createLocalExtension()
    await expect(ext.openConnection({} as never, {} as never)).rejects.toThrow(/removed in Cyber Mouse 2\.5\.15/)
  })
})
