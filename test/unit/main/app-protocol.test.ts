import path from 'node:path'
import { describe, expect, it, vi } from 'vitest'

vi.mock('electron', () => ({
  protocol: { registerSchemesAsPrivileged: vi.fn(), handle: vi.fn() },
}))

import { resolveRendererPath, RENDERER_URL } from '../../../src/main/core/app-protocol'

const dir = path.join(path.sep, 'app', 'out', 'renderer')

describe('resolveRendererPath', () => {
  it('serves the interface over the app scheme, never file://', () => {
    expect(RENDERER_URL.startsWith('cyber-mouse://app/')).toBe(true)
    expect(resolveRendererPath(RENDERER_URL, dir)).toBe(path.join(dir, 'index.html'))
    expect(resolveRendererPath('cyber-mouse://app/', dir)).toBe(path.join(dir, 'index.html'))
    expect(resolveRendererPath('cyber-mouse://app/assets/index-abc.js', dir)).toBe(
      path.join(dir, 'assets', 'index-abc.js'),
    )
  })

  it('refuses other schemes, hosts and path escapes', () => {
    expect(resolveRendererPath('file:///app/out/renderer/index.html', dir)).toBeNull()
    expect(resolveRendererPath('cyber-mouse://evil/index.html', dir)).toBeNull()
    expect(resolveRendererPath('cyber-mouse://app/%2e%2e%2fmain%2findex.js', dir)).toBeNull()
    expect(resolveRendererPath('cyber-mouse://app/assets/%2e%2e%2f%2e%2e%2fmain%2findex.js', dir)).toBeNull()
    // dot segments the URL parser normalizes stay inside the renderer folder
    expect(resolveRendererPath('cyber-mouse://app/../main/index.js', dir)).toBe(path.join(dir, 'main', 'index.js'))
    expect(resolveRendererPath('not a url', dir)).toBeNull()
  })
})
