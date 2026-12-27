// Category B fixes: SSH/SFTP/terminal/tunnels/transfers.
import { describe, expect, it, vi } from 'vitest'
import { execSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import fs from 'node:fs'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { PassThrough, Readable } from 'node:stream'
import zlib from 'node:zlib'

vi.mock('electron', () => ({
  ipcMain: { handle: () => {}, on: () => {} },
  nativeImage: { createFromPath: () => ({}) },
  shell: { trashItem: async () => {}, openPath: async () => '' },
  safeStorage: {
    isEncryptionAvailable: () => false,
    encryptString: (value: string) => Buffer.from(value),
    decryptString: (value: Buffer) => value.toString(),
  },
}))

import { ConnectionRegistry } from '../../../src/main/core/connections'
import { callWithTimeout, cdCommand, exec, execSplit } from '../../../src/main/core/shell'
import {
  authOrder,
  keyboardAnswers,
  SshConnector,
  STRICT_PQ_KEX,
  usableAgentSocket,
} from '../../../src/main/core/ssh-connector'
import { renameTargetTaken } from '../../../src/main/features/files/browse'
import { DragCache } from '../../../src/main/features/files/drag-out'
import { validAppPath } from '../../../src/main/features/files/external-edit'
import { removeTree } from '../../../src/main/features/files/remove'
import { chmodTree } from '../../../src/main/features/files/selection-info'
import { downloadCapped, exists } from '../../../src/main/features/files/sftp'
import { local } from '../../../src/main/features/storage/local-storage'
import { sftpOver } from '../../../src/main/features/storage/sftp-over'
import * as sync from '../../../src/main/features/sync/sync'
import { TransferEngine } from '../../../src/main/features/transfers/transfer-files'
import { Transfers } from '../../../src/main/features/transfers/transfers'
import { socks5 } from '../../../src/main/features/tunnels/socks5'
import { bindMatches, bindScore, Tunnels } from '../../../src/main/features/tunnels/tunnels'
import * as archive from '../../../src/shared/files/archive'

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'cyber-mouse-b-'))
const modeOf = (file: string) => fs.statSync(file).mode & 0o7777

function connector(overrides: Record<string, unknown> = {}) {
  return new SshConnector({
    extension: () => ({ connectionAuth: async () => null, owns: () => false }),
    t: (key: string) => key,
    persistServers: () => {},
    isMas: false,
    isWin: false,
    agentForward: () => false,
    confirmHostKey: async () => false,
    ...overrides,
  } as never)
}

const server = (overrides: Record<string, unknown> = {}) =>
  ({ id: 's1', name: 'S', host: 'example.com', port: 22, user: 'root', ...overrides }) as never

describe('medium 1/2/6: connector guards', () => {
  it('refuses removed server types in connect and credentials', async () => {
    const ssh = connector()
    await expect(ssh.connect(server({ type: 'ftp' }))).rejects.toThrow(/removed/)
    await expect(ssh.credentials(server({ type: 's3' }))).rejects.toThrow(/removed/)
  })

  it('biometric gate + agent forwarding fails closed instead of signing in Electron', async () => {
    const dir = tmp()
    const key = path.join(dir, 'id_key')
    fs.writeFileSync(key, 'not-a-key')
    const sockPath = path.join(dir, 'agent.sock')
    const agentServer = net.createServer()
    await new Promise<void>(resolve => agentServer.listen(sockPath, resolve))
    const previous = process.env.SSH_AUTH_SOCK
    process.env.SSH_AUTH_SOCK = sockPath
    try {
      const socketFor = vi.fn(async () => ({ socket: '/helper.sock' }))
      const ssh = connector({
        agentForward: () => true,
        gateSignatures: () => true,
        keyHelper: { socketFor },
      })
      await expect(ssh.connect(server({ key, authMode: 'key' }))).rejects.toThrow(/Agent forwarding is on/)
      expect(socketFor).not.toHaveBeenCalled()
    } finally {
      if (previous === undefined) delete process.env.SSH_AUTH_SOCK
      else process.env.SSH_AUTH_SOCK = previous
      agentServer.close()
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('strict PQ refuses reuse of a classical session', () => {
    const strict = connector({ strictPostQuantumKex: () => true })
    expect(strict.canReuse({ negotiatedKex: 'curve25519-sha256' })).toBe(false)
    expect(strict.canReuse({ negotiatedKex: STRICT_PQ_KEX })).toBe(true)
    expect(strict.canReuse(undefined)).toBe(false)
    const relaxed = connector({ strictPostQuantumKex: () => false })
    expect(relaxed.canReuse({ negotiatedKex: 'curve25519-sha256' })).toBe(true)
    const registry = new ConnectionRegistry({ send: () => {} } as never, () => 'lost')
    registry.add('c1', {
      client: { negotiatedKex: 'curve25519-sha256' } as never,
      sftp: {} as never,
      server: server(),
    })
    expect(registry.findClient('s1', client => strict.canReuse(client))).toBeUndefined()
    expect(registry.findOpen('s1', client => strict.canReuse(client))).toBeUndefined()
  })

  it('auth order is key/agent before password; keyboard-interactive only answers password prompts', () => {
    expect(authOrder({ key: true, agent: true, password: true })).toEqual([
      'none',
      'publickey',
      'agent',
      'password',
      'keyboard-interactive',
    ])
    expect(authOrder({ key: false, agent: false, password: false })).toEqual(['none'])
    expect(
      keyboardAnswers(
        [
          { prompt: 'Password: ', echo: false },
          { prompt: 'One-time code: ', echo: false },
          { prompt: 'Username: ', echo: true },
        ],
        'secret',
      ),
    ).toEqual(['secret', '', ''])
    expect(keyboardAnswers([{ prompt: 'Password: ', echo: true }], 'secret')).toEqual([''])
    expect(
      keyboardAnswers(
        [
          { prompt: 'One-time password (OATH) for user: ', echo: false },
          { prompt: 'New password: ', echo: false },
          { prompt: 'Verification token: ', echo: false },
        ],
        'secret',
      ),
    ).toEqual(['', '', ''])
  })

  it('agent socket: symlink and sticky /tmp are usable, writable non-sticky parent is not', async () => {
    const dir = tmp()
    const sockPath = path.join(dir, 'agent.sock')
    const agentServer = net.createServer()
    await new Promise<void>(resolve => agentServer.listen(sockPath, resolve))
    const link = path.join(dir, 'link.sock')
    fs.symlinkSync(sockPath, link)
    expect(usableAgentSocket(link)).toBe(link)
    const open = path.join(dir, 'open')
    fs.mkdirSync(open)
    fs.chmodSync(open, 0o777)
    const openSock = path.join(open, 'agent.sock')
    const openServer = net.createServer()
    await new Promise<void>(resolve => openServer.listen(openSock, resolve))
    expect(usableAgentSocket(openSock)).toBeUndefined()
    agentServer.close()
    openServer.close()
    fs.rmSync(dir, { recursive: true, force: true })
  })
})

describe('medium 4/15: shell timeouts and Windows cd', () => {
  it('call times out and ends the hung session', async () => {
    const end = vi.fn()
    const target = { readdir: () => {}, end }
    await expect(callWithTimeout(target, 'readdir', 20, '/x')).rejects.toThrow(/Timed out/)
    expect(end).toHaveBeenCalledOnce()
  })

  it('exec deadline covers opening the channel', async () => {
    const never = { exec: () => {} }
    await expect(exec(never as never, 'true', { timeout: 20 })).resolves.toEqual({ code: 124, out: '' })
    const split = await execSplit(never as never, 'true', { timeout: 20 })
    expect(split).toMatchObject({ code: 124, timeout: true })
  })

  it('Windows cd uses PowerShell -LiteralPath with single quotes', () => {
    expect(cdCommand("/C:/Users/$(calc)/it's")).toBe("Set-Location -LiteralPath 'C:/Users/$(calc)/it''s'")
    expect(cdCommand('/home/user/$(calc)')).toBe("cd '/home/user/$(calc)'")
    expect(cdCommand('/C:/x\u2019; calc; \u2018')).toBe(
      "Set-Location -LiteralPath 'C:/x\u2019\u2019; calc; \u2018\u2018'",
    )
  })
})

describe('medium 3: transfer modes', () => {
  it('preserves file/dir modes, strips setuid, restricts an existing broader target', async () => {
    const root = tmp()
    try {
      const src = path.join(root, 'src')
      fs.mkdirSync(path.join(src, 'sub'), { recursive: true })
      fs.writeFileSync(path.join(src, 'secret'), 's')
      fs.chmodSync(path.join(src, 'secret'), 0o600)
      fs.writeFileSync(path.join(src, 'sub', 'tool'), 't')
      fs.chmodSync(path.join(src, 'sub', 'tool'), 0o4755)
      fs.chmodSync(path.join(src, 'sub'), 0o750)
      const holder: { engine?: TransferEngine } = {}
      const manager = new Transfers(
        () => {},
        null,
        (job, resuming) => (holder.engine as TransferEngine).runJob(job, resuming),
      )
      holder.engine = new TransferEngine(manager, () => null)
      const dst = path.join(root, 'dst')
      expect(
        await manager.run('c', 'download', 'x', {
          refs: { src: { disk: true }, dst: { disk: true } },
          top: [{ source: src, target: dst }],
        }),
      ).toBe(true)
      expect(modeOf(path.join(dst, 'secret'))).toBe(0o600)
      expect(modeOf(path.join(dst, 'sub', 'tool'))).toBe(0o755)
      expect(modeOf(path.join(dst, 'sub'))).toBe(0o750)
      // overwrite an existing world-readable target with a 0600 source
      fs.chmodSync(path.join(dst, 'secret'), 0o666)
      expect(
        await manager.run('c', 'download', 'y', {
          refs: { src: { disk: true }, dst: { disk: true } },
          top: [{ source: path.join(src, 'secret'), target: path.join(dst, 'secret') }],
          policy: 'overwrite',
        }),
      ).toBe(true)
      expect(modeOf(path.join(dst, 'secret'))).toBe(0o600)
    } finally {
      fs.rmSync(root, { recursive: true, force: true })
    }
  })
})

describe('medium 5 + tunnel lows', () => {
  it('stopping a tunnel while it connects ends the orphan session', async () => {
    let resolveClient: (client: unknown) => void = () => {}
    const tunnels = new Tunnels({
      connect: () => new Promise(resolve => (resolveClient = resolve as never)),
    })
    const starting = tunnels.start({
      id: 't1',
      serverId: 'srv',
      type: 'local',
      bindHost: '127.0.0.1',
      bindPort: 18080,
      destHost: 'db.internal',
      destPort: 5432,
    })
    await new Promise(resolve => setTimeout(resolve, 0)) // let connect() be called
    tunnels.stop('t1')
    const client = new EventEmitter() as EventEmitter & Record<string, unknown>
    client.ended = false
    client.end = () => {
      client.ended = true
    }
    resolveClient(client)
    await expect(starting).rejects.toThrow('tunnel.cancelled')
    expect(client.ended).toBe(true)
  })

  it('remote tunnels match bind address, not only port', () => {
    expect(bindMatches('localhost', '127.0.0.1')).toBe(true)
    expect(bindMatches('127.0.0.1', '::1')).toBe(true)
    expect(bindMatches('127.0.0.1', '192.0.2.5')).toBe(false)
    expect(bindMatches('192.0.2.5', '192.0.2.5')).toBe(true)
    expect(bindMatches('0.0.0.0', '192.0.2.5')).toBe(true)
    expect(bindMatches('localhost', undefined)).toBe(false)
    expect(bindScore('::1', '::1')).toBeGreaterThan(bindScore('127.0.0.1', '::1'))
    expect(bindScore('127.0.0.1', '127.0.0.1')).toBeGreaterThan(bindScore('0.0.0.0', '127.0.0.1'))
  })

  it('a link that turns out classical after strict PQ is switched on is not reused', async () => {
    const clients: Array<EventEmitter & Record<string, unknown>> = []
    let connects = 0
    const tunnels = new Tunnels({
      connect: async () => {
        connects++
        const client = new EventEmitter() as EventEmitter & Record<string, unknown>
        client.negotiatedKex = connects === 1 ? 'curve25519-sha256' : 'mlkem768x25519-sha256'
        client.ended = false
        client.end = () => {
          client.ended = true
          client.emit('close')
        }
        clients.push(client)
        return client as never
      },
      reuseAllowed: client => client.negotiatedKex === 'mlkem768x25519-sha256',
    })
    const def = (id: string, bindPort: number) => ({
      id,
      serverId: 'srv',
      type: 'local',
      bindHost: '127.0.0.1',
      bindPort,
      destHost: 'db.internal',
      destPort: 5432,
    })
    const first = tunnels.start(def('ta', 18081))
    const second = tunnels.start(def('tb', 18082))
    await expect(first).resolves.toMatchObject({ state: 'active' })
    await expect(second).resolves.toMatchObject({ state: 'active' })
    expect(connects).toBe(2)
    expect(clients[0]?.ended).toBe(true)
    tunnels.stopAll()
  })
})

describe('medium 16: local chmod tree does not follow links', () => {
  it('skips a linked folder and refuses a linked root', async () => {
    const root = tmp()
    try {
      fs.mkdirSync(path.join(root, 'tree'))
      fs.mkdirSync(path.join(root, 'outside'))
      fs.writeFileSync(path.join(root, 'tree', 'file'), 'x')
      fs.chmodSync(path.join(root, 'tree', 'file'), 0o644)
      fs.writeFileSync(path.join(root, 'outside', 'secret'), 's')
      fs.chmodSync(path.join(root, 'outside', 'secret'), 0o600)
      fs.symlinkSync(path.join(root, 'outside'), path.join(root, 'tree', 'link'))
      const files = sftpOver(local({ root })) as never
      await chmodTree(files, '/tree', { mode: '777', scope: 'all', owner: null })
      expect(modeOf(path.join(root, 'tree', 'file'))).toBe(0o777)
      expect(modeOf(path.join(root, 'outside', 'secret'))).toBe(0o600)
      await expect(chmodTree(files, '/tree/link', { mode: '777', scope: 'all', owner: null })).rejects.toThrow(
        /symbolic link/,
      )
    } finally {
      fs.rmSync(root, { recursive: true, force: true })
    }
  })
})

describe('lows: caps, traversal, rename, drop, edit, archive', () => {
  it('downloadCapped enforces actual bytes and removes the partial file', async () => {
    const root = tmp()
    const localFile = path.join(root, 'out')
    const files = { createReadStream: () => Readable.from([Buffer.alloc(100)]) } as never
    await expect(downloadCapped(files, '/big', localFile, { maxBytes: 10 })).rejects.toThrow(/limit/)
    expect(fs.existsSync(localFile)).toBe(false)
    fs.rmSync(root, { recursive: true, force: true })
  })

  it('case-only rename is allowed unless the exact new name exists', async () => {
    const files = (names: string[]) =>
      ({
        lstat: (_p: string, cb: (e: null, v: unknown) => void) => cb(null, { isDirectory: () => false }),
        readdir: (_p: string, cb: (e: null, v: unknown) => void) =>
          cb(
            null,
            names.map(filename => ({ filename, longname: '', attrs: {} })),
          ),
      }) as never
    expect(await renameTargetTaken(files(['foo']), '/d/foo', '/d/Foo')).toBe(false)
    expect(await renameTargetTaken(files(['foo', 'Foo']), '/d/foo', '/d/Foo')).toBe(true)
    expect(await renameTargetTaken(files(['bar']), '/d/foo', '/d/bar')).toBe(true)
  })

  it('drag:start only accepts prepared paths', () => {
    const cache = new DragCache({ connections: { files: () => ({}), get: () => ({}) }, t: (k: string) => k } as never)
    expect(cache.isPrepared(['/etc/passwd'])).toBe(false)
    expect(cache.isPrepared('nope')).toBe(false)
    expect(cache.isPrepared([])).toBe(false)
  })

  it('sync scan and plan reject traversal names', async () => {
    const side = {
      info: async () => ({ isDirectory: true, size: 0, mtime: 0 }),
      entries: async () => [{ name: '../../victim', isLink: false, isDirectory: false, size: 1, mtime: 0 }],
      join: (...parts: string[]) => parts.join('/'),
    }
    await expect(sync.scan(side as never, '/root')).rejects.toThrow(/unsafe/)
    expect(() => sync.plan([{ rel: '../victim', kind: 'delete', checked: true }], '/local', '/remote')).toThrow(
      /unsafe/,
    )
  })

  it('exists sees a broken symlink; drop survives a missing tmp folder', async () => {
    const files = {
      lstat: (_p: string, cb: (e: null, v: unknown) => void) => cb(null, { isDirectory: () => false }),
      stat: (_p: string, cb: (e: Error) => void) => cb(new Error('ENOENT')),
    } as never
    expect(await exists(files, '/broken-link')).toBe(true)
    const sent: unknown[] = []
    const registry = new ConnectionRegistry({ send: (...args: unknown[]) => sent.push(args) } as never, () => 'lost')
    registry.add('c1', { tmp: [path.join(os.tmpdir(), 'cyber-mouse-missing-' + Date.now())] })
    expect(() => registry.drop('c1')).not.toThrow()
    expect(sent).toEqual([['conn:closed', 'c1']])
  })

  it('removeTree caps depth', async () => {
    const files = {
      lstat: (_p: string, cb: (e: null, v: unknown) => void) =>
        cb(null, { isDirectory: () => true, isSymbolicLink: () => false }),
      readdir: (_p: string, cb: (e: null, v: unknown) => void) =>
        cb(null, [{ filename: 'next', longname: '', attrs: { mode: 0o40755, size: 0, mtime: 0, uid: 0, gid: 0 } }]),
      unlink: (_p: string, cb: (e: null) => void) => cb(null),
      rmdir: (_p: string, cb: (e: null) => void) => cb(null),
    } as never
    await expect(removeTree(files, '/root')).rejects.toThrow(/too deep/)
  })

  it('sftp:edit appPath validation', () => {
    const root = tmp()
    const app = path.join(root, 'Editor.app')
    fs.mkdirSync(app)
    expect(validAppPath(undefined, true)).toBe(true)
    expect(validAppPath('Visual Studio Code', true)).toBe(true)
    expect(validAppPath(app, true)).toBe(true)
    expect(validAppPath('/bin/sh', true)).toBe(false)
    expect(validAppPath('x; rm -rf /', true)).toBe(false)
    expect(validAppPath('internal', true)).toBe(false)
    expect(validAppPath('/nonexistent/Editor.app', true)).toBe(false)
    fs.rmSync(root, { recursive: true, force: true })
  })

  it('archive extraction refuses overwrite by default, replaces only when confirmed', () => {
    const root = tmp()
    try {
      const q = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`
      fs.writeFileSync(path.join(root, 'x.gz'), zlib.gzipSync('new'))
      fs.writeFileSync(path.join(root, 'x'), 'old')
      let code = 0
      try {
        execSync(archive.command('x.gz', path.join(root, 'x.gz'), root, q) as string, {
          shell: '/bin/sh',
          stdio: 'pipe',
        })
      } catch (error) {
        code = (error as { status: number }).status
      }
      expect(code).toBe(17)
      expect(fs.readFileSync(path.join(root, 'x'), 'utf8')).toBe('old')
      execSync(archive.command('x.gz', path.join(root, 'x.gz'), root, q, { overwrite: true }) as string, {
        shell: '/bin/sh',
      })
      expect(fs.readFileSync(path.join(root, 'x'), 'utf8')).toBe('new')
      // folder archive into an existing folder is refused without overwrite
      const cmd = archive.command('site.tar.gz', '/srv/site.tar.gz', '/srv/site', q) as string
      expect(cmd).toContain('EXISTS')
      expect(cmd).not.toContain('mkdir -p')
    } finally {
      fs.rmSync(root, { recursive: true, force: true })
    }
  })
})

describe('SOCKS5 lows', () => {
  const pair = async (open: (host: string, port: number) => Promise<PassThrough>, options = {}) => {
    const server = net.createServer(sock => socks5(sock, open, options))
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    const port = (server.address() as net.AddressInfo).port
    const client = net.connect(port, '127.0.0.1')
    await new Promise<void>(resolve => client.once('connect', resolve))
    return { server, client }
  }

  it('accepts pipelined data larger than the handshake cap', async () => {
    const channel = new PassThrough()
    const received: Buffer[] = []
    channel.on('data', chunk => received.push(chunk as Buffer))
    const { server, client } = await pair(async () => channel)
    const rest = Buffer.alloc(2000, 65)
    client.write(Buffer.concat([Buffer.from([5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 80]), rest]))
    await new Promise(resolve => setTimeout(resolve, 100))
    expect(Buffer.concat(received).length).toBe(2000)
    client.destroy()
    server.close()
  })

  it('drops a handshake that never finishes and an open that never answers', async () => {
    const idle = await pair(async () => new PassThrough(), { handshakeTimeoutMs: 30 })
    await new Promise<void>(resolve => idle.client.once('close', () => resolve()))
    idle.server.close()
    const hanging = await pair(() => new Promise<PassThrough>(() => {}), { openTimeoutMs: 30 })
    const bytes: Buffer[] = []
    hanging.client.on('data', chunk => bytes.push(chunk as Buffer))
    hanging.client.write(Buffer.from([5, 1, 0]))
    await new Promise(resolve => setTimeout(resolve, 20))
    hanging.client.write(Buffer.from([5, 1, 0, 1, 127, 0, 0, 1, 0, 80]))
    // greeting [5,0] then the REFUSED reply [5,5,...]: poll, parallel test
    // load can delay timers well past a fixed sleep
    const deadline = Date.now() + 5000
    while (Buffer.concat(bytes).length < 12 && Date.now() < deadline)
      await new Promise(resolve => setTimeout(resolve, 10))
    expect(Buffer.concat(bytes)[3]).toBe(5) // REFUSED reply code
    hanging.client.destroy()
    hanging.server.close()
  })
})
