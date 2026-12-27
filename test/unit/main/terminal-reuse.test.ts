// Terminal reuse: with a live SFTP connection, the SSH terminal opens a
// shell channel on the same client instead of a fresh handshake; closing
// the pane must not end the shared client.
import { describe, it } from 'vitest'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { ConnectionRegistry } from '../../../src/main/core/connections'
import { openShell } from '../../../src/main/features/terminal/ipc'

function fakeClient() {
  const client = new EventEmitter() as EventEmitter & Record<string, unknown>
  client.ended = false
  client.end = () => {
    client.ended = true
  }
  client.shell = (_opts: unknown, cb: (e: Error | null, stream: unknown) => void) => {
    const stream = new EventEmitter() as EventEmitter & Record<string, unknown>
    stream.write = () => {}
    stream.setWindow = () => {}
    client.stream = stream
    cb(null, stream)
  }
  return client
}

function fakeCtx(connections: ConnectionRegistry, connect: () => Promise<unknown>) {
  return {
    connections,
    extension: {},
    window: { send: () => {} },
    servers: { resolve: async () => ({ id: 'srv1', name: 'S', host: 'h', port: 22, user: 'root' }) },
    ssh: { connect, canReuse: () => true },
    settings: { logsTerminalsOf: () => false },
  } as never
}

const logs = { write: () => {}, stop: () => {}, start: () => null } as never

describe('terminal connection reuse', () => {
  it('reuses the live SFTP client and does not end it when the pane closes', async () => {
    const connections = new ConnectionRegistry({ send: () => {} } as never, () => 'lost')
    const client = fakeClient()
    const server = { id: 'srv1', name: 'S', host: 'h', port: 22, user: 'root' }
    connections.add('sftp1', { client: client as never, sftp: {} as never, server: server as never })
    let freshConnects = 0
    const ctx = fakeCtx(connections, async () => {
      freshConnects++
      return fakeClient()
    })
    await openShell(ctx, logs, { id: 'term1', serverId: 'srv1', cols: 80, rows: 24 })
    assert.equal(freshConnects, 0)
    assert.equal(connections.get('term1')?.sharedClient, true)
    ;(client.stream as EventEmitter).emit('close')
    assert.equal(client.ended, false)
    assert.equal(connections.get('term1'), undefined)
    assert(connections.get('sftp1'))
  })

  it('connects fresh when no live connection exists', async () => {
    const connections = new ConnectionRegistry({ send: () => {} } as never, () => 'lost')
    const client = fakeClient()
    let freshConnects = 0
    const ctx = fakeCtx(connections, async () => {
      freshConnects++
      return client
    })
    await openShell(ctx, logs, { id: 'term2', serverId: 'srv1', cols: 80, rows: 24 })
    assert.equal(freshConnects, 1)
    assert.equal(connections.get('term2')?.sharedClient, false)
    ;(client.stream as EventEmitter).emit('close')
    assert.equal(client.ended, true)
  })
})
