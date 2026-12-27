import { it } from 'vitest'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import assert from 'node:assert/strict'
import * as typed1 from '../../../src/main/features/config-transfer/config-transfer'
import * as typed2 from '../../../src/main/core/persistent-list'

// loose data on purpose: the modules are called untyped
const c: any = typed1
const { readList, writeList }: any = typed2

it('configuration transfer (age backup merge; no ZIP path)', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cyberdog-bundle-'))
  try {
    const data = {
      groups: [{ id: 'g', name: 'Production', favorite: true }],
      servers: [
        {
          id: 's',
          name: 'API',
          host: 'example.org',
          port: 22,
          user: 'app',
          group: 'g',
          website: 'https://example.org',
          tags: ['production'],
          downloadDir: '/tmp/downloads',
          pass: 'SECRET',
          fp: 'HOSTKEY',
          key: '/key',
        },
      ],
      actions: [{ id: 'a', name: 'Status', script: 'uptime' }],
      paths: [
        { id: 'p', name: 'Logs', path: '/srv/logs', serverId: 's' },
        { id: 'p2', name: 'Tmp', path: '/tmp' },
      ],
    }
    const selection = Object.fromEntries(c.TYPES.map(k => [k, data[k].map(x => x.id)]))
    const linked = c.linkPaths(data.paths, data.servers)
    const relinked = c.linkPaths(linked, [{ ...data.servers[0], id: 'new-id' }])
    assert.equal(relinked[0].serverId, 'new-id', 'saved endpoint survives recreated server IDs')
    assert.equal(relinked[1].serverId, undefined, 'global paths stay global')
    assert.equal(c.linkPaths(linked, [])[0].serverId, 's', 'missing servers never make private paths global')
    const portable = c.portable(data)
    const read = c.select(portable, selection)
    // the ZIP bundle path is gone and must not return
    assert.equal(c.writeBundle, undefined)
    assert.equal(c.readBundle, undefined)
    const empty = () => Object.fromEntries(c.TYPES.map(k => [k, []]))
    const imported = c.merge(empty(), read)
    assert.deepEqual(imported.added, { groups: 1, servers: 1, actions: 1, paths: 2 })
    assert.equal(imported.data.paths[0].serverId, imported.data.servers[0].id)
    assert.equal(imported.data.servers[0].group, imported.data.groups[0].id)
    assert.notEqual(imported.data.servers[0].id, 's')
    assert.equal(imported.data.groups[0].favorite, true)
    assert.equal(imported.data.servers[0].website, 'https://example.org')
    assert.deepEqual(imported.data.servers[0].tags, ['production'])
    assert.equal(imported.data.servers[0].downloadDir, '/tmp/downloads')
    assert.deepEqual(
      c.merge(imported.data, read).added,
      { groups: 0, servers: 0, actions: 0, paths: 0 },
      'reimport is idempotent',
    )
    const current = { ...empty(), servers: [{ id: 'local', host: 'EXAMPLE.ORG', port: 22, user: 'app', pass: 'KEEP' }] }
    const merged = c.merge(current, read)
    assert.equal(merged.data.servers.length, 1)
    assert.equal(merged.data.servers[0].pass, 'KEEP')
    assert.equal(merged.data.paths[0].serverId, 'local')
    assert.equal(current.servers[0].pass, 'KEEP')
    const pathOnly = c.select(portable, { groups: [], servers: [], actions: [], paths: ['p'] })
    assert.equal(pathOnly.servers.length, 0)
    assert.equal(c.merge(current, pathOnly).data.paths[0].serverId, 'local')
    assert.equal(c.merge(empty(), pathOnly).skipped, 1, 'missing server paths must not become global')
    assert.throws(() => c.merge(current, { ...read, actions: [{ name: 'bad', script: 4 }] }))
    assert.equal(current.servers.length, 1, 'invalid import does not mutate source data')
    const legacyBundle = {
      groups: [],
      servers: [{ name: 'Legacy', host: 'legacy', user: 'u', group: 'Old' }],
      actions: [],
      paths: [],
    }
    assert.equal(c.merge(empty(), legacyBundle).data.groups[0].name, 'Old')
    const saved = path.join(tmp, 'data', 'paths.json')
    writeList(saved, data.paths)
    writeList(saved, [...data.paths, { id: 'p3', path: '/var' }])
    assert.equal(readList(saved).length, 3)
    fs.writeFileSync(saved, '{"truncated":')
    assert.equal(readList(saved).length, 2, 'recover previous valid paths after interrupted/corrupt write')
    assert(!fs.existsSync(saved), 'corrupt primary was quarantined, not deleted or kept')
    assert(fs.readdirSync(path.dirname(saved)).some(n => n.startsWith('paths.json.corrupt-')))
    assert.equal(readList(saved).length, 2, 'backup survives missing primary file')
    writeList(saved, [])
    assert.deepEqual(readList(saved), [], 'intentionally deleted paths are not restored from backup')
    fs.writeFileSync(saved, 'corrupt')
    fs.unlinkSync(saved + '.bak')
    assert.throws(() => readList(saved), 'corrupt data is never silently treated as empty')
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})
