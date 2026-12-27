// Contract-to-handler cross-check: every invoke channel of the contract has
// exactly one registered handler in the main process, every send channel has
// a listener and a renderer sender, and every event channel has a main sender
// and a renderer listener. Fourteen dead channels once shipped behind a green
// suite because nothing checked this; a removed feature must take its
// channels with it, and a live channel must be reachable end to end.
import fs from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import { EVENT_CHANNELS, INVOKE_CHANNELS, SEND_CHANNELS } from '../../../src/shared/ipc/channels'

const root = path.join(__dirname, '../../..')

function sources(dir: string): string[] {
  return fs
    .readdirSync(path.join(root, dir), { recursive: true, encoding: 'utf8' })
    .filter(name => name.endsWith('.ts') || name.endsWith('.vue'))
    .map(name => fs.readFileSync(path.join(root, dir, name), 'utf8'))
}

function count(texts: string[], pattern: RegExp): Map<string, number> {
  const counts = new Map<string, number>()
  for (const text of texts)
    for (const match of text.matchAll(pattern)) counts.set(match[1]!, (counts.get(match[1]!) ?? 0) + 1)
  return counts
}

const main = sources('src/main')
const renderer = sources('src/renderer/src')
const handlers = count(main, /\bhandle\(\s*'([^']+)'/g)
const listeners = count(main, /\blisten\(\s*'([^']+)'/g)
const mainSends = count(main, /(?:\.send|\.sendUntyped)\(\s*'([^']+)'/g)
const rendererSends = count(renderer, /api\.send\(\s*'([^']+)'/g)
const rendererListens = count(renderer, /api\.on\(\s*'([^']+)'/g)
const rendererInvokes = count(renderer, /'([a-z0-9]+:[a-zA-Z0-9:_-]+)'/g)

describe('IPC contract wiring', () => {
  it('every invoke channel has exactly one handler, and no handler is outside the contract', () => {
    for (const channel of INVOKE_CHANNELS) expect(handlers.get(channel), channel).toBe(1)
    for (const channel of handlers.keys()) expect(INVOKE_CHANNELS, channel).toContain(channel)
  })

  it('every invoke channel has a renderer caller (no dead invoke channels)', () => {
    for (const channel of INVOKE_CHANNELS) expect(rendererInvokes.get(channel) ?? 0, channel).toBeGreaterThan(0)
  })

  it('every send channel has exactly one listener and a renderer sender', () => {
    for (const channel of SEND_CHANNELS) {
      expect(listeners.get(channel), channel).toBe(1)
      expect(rendererSends.get(channel) ?? 0, channel).toBeGreaterThan(0)
    }
    for (const channel of listeners.keys()) expect(SEND_CHANNELS, channel).toContain(channel)
  })

  it('every event channel has a main sender and a renderer listener (no dead events)', () => {
    for (const channel of EVENT_CHANNELS) {
      expect(mainSends.get(channel) ?? 0, channel).toBeGreaterThan(0)
      expect(rendererListens.get(channel) ?? 0, channel).toBeGreaterThan(0)
    }
  })

  it('removed surfaces stay removed', () => {
    const all = [...INVOKE_CHANNELS, ...SEND_CHANNELS, ...EVENT_CHANNELS]
    for (const dead of [
      'import:sources',
      'import:preview',
      'import:apply',
      'bastions:respond',
      'bastions:challenge',
      'bastions:challenge-closed',
      'action:run',
      'shared:changed',
    ])
      expect(all, dead).not.toContain(dead)
    // the live test-connection / trust channels remain
    for (const live of ['bastions:test', 'bastions:cancel', 'bastions:cancel-server', 'bastions:forget-trust'])
      expect(INVOKE_CHANNELS, live).toContain(live)
    expect(EVENT_CHANNELS).toContain('bastions:progress')
  })
})
