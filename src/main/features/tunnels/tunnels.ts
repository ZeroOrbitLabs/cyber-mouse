// SSH port forwarding: local (-L), remote (-R) and dynamic SOCKS5 (-D) tunnels.
// Each server gets one dedicated SSH connection, shared by all of its running tunnels and closed with the last one.
import type { TunnelDef, TunnelStatus, TunnelType } from '@shared/workspace/types'
import crypto from 'node:crypto'
import net, { type AddressInfo, type Server, type Socket } from 'node:net'
import type { Duplex } from 'node:stream'
import { socks5 } from './socks5'
import { fail, messageOf } from '@shared/errors'

export { socks5 } from './socks5'

export const TYPES: TunnelType[] = ['local', 'remote', 'dynamic']
const HOST = /^[A-Za-z0-9._:\-[\]%]{1,255}$/
const LOOPBACK = ['127.0.0.1', 'localhost', '::1']
const LISTEN_ERRORS: Record<string, string> = { EADDRINUSE: 'tunnel.port_in_use', EACCES: 'tunnel.port_denied' }

/** closing a stream that may already be gone */
const quietly = (close: () => unknown): void => {
  try {
    close()
  } catch {
    // already closed
  }
}

function port(v: unknown, allowZero = false): number {
  const n = Number(v)
  if (!Number.isInteger(n) || n < (allowZero ? 0 : 1) || n > 65535) fail('tunnel.invalid_port')
  return n
}

function host(v: unknown): string {
  const s = String(v ?? '').trim()
  if (!HOST.test(s)) fail('tunnel.invalid_host')
  return s.replace(/^\[|\]$/g, '')
}

const validId = (id: unknown): id is string => typeof id === 'string' && !!id && id.length <= 128
const isType = (type: unknown): type is TunnelType => TYPES.includes(type as TunnelType)

function bindHostOf(value: unknown, type: TunnelType): string {
  if (value !== undefined && value !== '') return host(value)
  return type === 'remote' ? 'localhost' : '127.0.0.1'
}

/** A saved tunnel definition, checked and reduced to its known fields. */
export function normalize(raw: unknown): TunnelDef {
  if (!raw || typeof raw !== 'object') fail('tunnel.invalid')
  const d = raw as Record<string, unknown>
  const type = isType(d.type) ? d.type : fail('tunnel.invalid_type')
  const serverId = validId(d.serverId) ? d.serverId : fail('tunnel.invalid')
  const def: TunnelDef = {
    id: validId(d.id) ? d.id : crypto.randomUUID(),
    serverId,
    type,
    name: String(d.name || '')
      .trim()
      .slice(0, 120),
    bindHost: bindHostOf(d.bindHost, type),
    bindPort: port(d.bindPort, type === 'remote'),
    auto: d.auto === true,
  }
  if (type !== 'dynamic') {
    def.destHost = host(d.destHost)
    def.destPort = port(d.destPort)
  }
  return def
}

/** How a tunnel reads in a list: "127.0.0.1:5433 → db.internal:5432" */
export function describe(d: TunnelDef): string {
  const bind = `${d.bindHost}:${d.bindPort}`
  if (d.type === 'dynamic') return `SOCKS5 ${bind}`
  const arrow = d.type === 'local' ? '→' : '⇠'
  return `${bind} ${arrow} ${d.destHost}:${d.destPort}`
}

/** reachable from other computers */
export const exposed = (d: TunnelDef): boolean => !LOOPBACK.includes(d.bindHost)

/** an SSH channel (or the socket it is bridged with) */
export type Channel = Duplex & { close?(): void }
export interface TcpInfo {
  destPort: number
  /** the address the server bound for this forwarded connection */
  destIP?: string
}

/** what the tunnels need of an ssh2 Client */
export interface TunnelClient {
  on(event: 'tcp connection', listener: (info: TcpInfo, accept: () => Channel, reject: () => void) => void): unknown
  on(event: 'close', listener: () => void): unknown

  negotiatedKex?: string
  forwardOut(srcIP: string, srcPort: number, dstIP: string, dstPort: number, cb: Callback<Channel>): unknown
  forwardIn(host: string, port: number, cb: Callback<number>): unknown
  unforwardIn(host: string, port: number, cb: () => void): unknown
  end(): unknown
}
type Callback<T> = (error: Error | undefined, value: T) => void

export interface TunnelDeps {
  connect(serverId: string): Promise<TunnelClient>
  /** may this live session be reused for a new tunnel (strict-PQ kex check)? */
  reuseAllowed?(client: TunnelClient): boolean
  /** informs the window */
  send?(channel: 'tunnels:state', status: TunnelStatus): void
  listen?: (onConnection: (sock: Socket) => void) => Server
  dial?: (port: number, host: string) => Socket
}

/** the SSH connection of a server, shared by its tunnels */
interface Link {
  client: TunnelClient | null
  ready: Promise<TunnelClient>
  users: Set<string>
}

/** two streams bridged together */
interface Bridge {
  a: Duplex
  b: Duplex
}

interface Running {
  def: TunnelDef
  state: TunnelStatus['state']
  error: string | null
  conns: Set<Bridge>
  /** local sockets still handshaking/opening, counted against the connection cap */
  pending: number
  server: Server | null
  boundPort: number | null
  link: Link | null
  lastError?: string
}

const LIVE: TunnelStatus['state'][] = ['starting', 'active']
/** one tunnel must not accumulate unbounded local sockets/channels */
export const MAX_TUNNEL_CONNECTIONS = 256
const FORWARD_TIMEOUT_MS = 30000

const snapshot = (r: Running): TunnelStatus => ({
  ...{ id: r.def.id, serverId: r.def.serverId, state: r.state, error: r.error || null },
  ...{ connections: r.conns.size, boundPort: r.boundPort ?? null },
})

function closeBridge({ a, b }: Bridge): void {
  quietly(() => a.destroy())
  quietly(() => b.destroy())
}

/** A remote connection must arrive on the bind address its tunnel asked for, not
 * merely the same port on another interface the server also forwards. */
const normalizeHost = (host: string): string => host.replace(/^\[|\]$/g, '').toLowerCase()
const isLoopback = (host: string): boolean => host === 'localhost' || host === '127.0.0.1' || host === '::1'

export function bindMatches(bindHost: string, destIP: string | undefined): boolean {
  return bindScore(bindHost, destIP) > 0
}

/** How specifically a bind address matches a forwarded connection: exact beats
 * loopback equivalence beats wildcard, so same-port tunnels route correctly. */
export function bindScore(bindHost: string, destIP: string | undefined): number {
  if (!destIP) return 0
  const bind = normalizeHost(bindHost)
  const dest = normalizeHost(destIP)
  if (bind === dest) return 3
  if (isLoopback(bind) && isLoopback(dest)) return 2
  if (bind === '0.0.0.0' || bind === '::' || bind === '*') return 1
  return 0
}

/** -R: the server listens and sends each connection back */
const forwardIn = (client: TunnelClient, def: TunnelDef): Promise<number> =>
  new Promise((ok, ko) => {
    client.forwardIn(def.bindHost, def.bindPort, (e, p) =>
      e ? ko(new Error('tunnel.remote_refused')) : ok(def.bindPort || p),
    )
  })

export class Tunnels {
  /** tunnel id -> what it is doing */
  private readonly running = new Map<string, Running>()
  /** server id -> its SSH connection */
  private readonly links = new Map<string, Link>()
  private readonly deps: Required<TunnelDeps>

  constructor(deps: TunnelDeps) {
    const defaults = { send: () => {}, listen: net.createServer, dial: net.connect }
    this.deps = { ...defaults, ...deps } as Required<TunnelDeps>
  }

  private notify(r: Running): void {
    this.deps.send('tunnels:state', snapshot(r))
  }

  private current(r: Running): boolean {
    return this.running.get(r.def.id) === r
  }

  private link(serverId: string): Link {
    const known = this.links.get(serverId)
    if (known && (!known.client || !this.deps.reuseAllowed || this.deps.reuseAllowed(known.client))) return known
    // a live session that no longer satisfies the reuse rule (classical kex under
    // strict PQ) keeps serving its own tunnels; new tunnels get a fresh link
    const l: Link = { client: null, users: new Set(), ready: Promise.resolve(null as unknown as TunnelClient) }
    l.ready = Promise.resolve()
      .then(() => this.deps.connect(serverId))
      .then(
        client => this.linked(serverId, l, client),
        (e: unknown) => {
          if (this.links.get(serverId) === l) this.links.delete(serverId)
          throw e
        },
      )
    this.links.set(serverId, l)
    return l
  }

  private linked(serverId: string, l: Link, client: TunnelClient): TunnelClient {
    // every tunnel that wanted this link was stopped while it connected:
    // an authenticated session nobody owns must not be left behind
    if (this.links.get(serverId) !== l || l.users.size === 0) {
      quietly(() => client.end())
      throw new Error('tunnel.cancelled')
    }
    l.client = client
    client.on('tcp connection', (info, accept, reject) => this.incoming(l, info, { accept, reject }))
    client.on('close', () => {
      if (this.links.get(serverId) === l) this.links.delete(serverId)
      for (const id of [...l.users]) {
        const r = this.running.get(id)
        if (r) this.teardown(r, 'error', 'tunnel.connection_lost')
      }
    })
    return client
  }

  private release(r: Running): void {
    const l = r.link
    if (!l) return
    l.users.delete(r.def.id)
    r.link = null
    if (l.users.size) return
    if (this.links.get(r.def.serverId) === l) this.links.delete(r.def.serverId)
    l.client?.end()
  }

  /** remote tunnel: the server accepted a connection on the forwarded port */
  private incoming(l: Link, info: TcpInfo, { accept, reject }: { accept: () => Channel; reject: () => void }): void {
    const candidates = [...this.running.values()]
      .filter(x => x.link === l && x.def.type === 'remote' && x.state === 'active' && x.boundPort === info.destPort)
      .map(x => ({ x, score: bindScore(x.def.bindHost, info.destIP) }))
      .filter(({ score }) => score > 0)
      .sort((a, b) => b.score - a.score)
    const r = candidates[0]?.x
    if (!r || r.conns.size >= MAX_TUNNEL_CONNECTIONS) return reject()
    const ch = accept()
    const sock = this.deps.dial(r.def.destPort ?? 0, r.def.destHost ?? '')
    this.track(r, sock, ch)
    sock.on('connect', () => ch.pipe(sock).pipe(ch))
    sock.on('error', (e: NodeJS.ErrnoException) => {
      r.lastError = e.code || e.message
      quietly(() => ch.close?.())
      ch.destroy()
    })
  }

  private track(r: Running, a: Duplex, b: Duplex): void {
    const item = { a, b }
    r.conns.add(item)
    this.notify(r)
    let gone = false
    const end = (): void => {
      if (gone) return
      gone = true
      r.conns.delete(item)
      closeBridge(item)
      if (this.current(r)) this.notify(r)
    }
    a.on('close', end)
    b.on('close', end)
    a.on('error', () => {})
    b.on('error', () => {})
  }

  private forward(r: Running, target: { host: string; port: number }, sock: Socket): Promise<Channel> {
    return new Promise((ok, ko) => {
      const client = r.link?.client
      if (!client) return ko(new Error('tunnel.connection_lost'))
      const from = sock.remoteAddress || '127.0.0.1'
      let settled = false
      const timer = setTimeout(() => {
        if (settled) return
        settled = true
        ko(new Error('tunnel.connection_lost'))
      }, FORWARD_TIMEOUT_MS)
      timer.unref?.()
      client.forwardOut(from, sock.remotePort || 0, target.host, target.port, (e, ch) => {
        if (settled) {
          if (!e) quietly(() => ch.destroy())
          return
        }
        settled = true
        clearTimeout(timer)
        if (e) ko(e)
        else ok(ch)
      })
    })
  }

  /** a connection to a local (-L) or SOCKS (-D) port */
  private accept(r: Running, sock: Socket): void {
    if (r.conns.size + r.pending >= MAX_TUNNEL_CONNECTIONS) {
      sock.destroy()
      return
    }
    r.pending++
    let counted = true
    const settled = (): void => {
      if (!counted) return
      counted = false
      r.pending = Math.max(0, r.pending - 1)
    }
    sock.once('close', settled)
    const established = (): void => {
      sock.removeListener('close', settled)
      settled()
    }
    if (r.def.type !== 'local') {
      socks5(sock, (h, p) =>
        this.forward(r, { host: h, port: p }, sock).then(ch => (this.track(r, sock, ch), established(), ch)),
      )
      return
    }
    sock.pause()
    this.forward(r, { host: r.def.destHost ?? '', port: r.def.destPort ?? 0 }, sock).then(
      ch => {
        this.track(r, sock, ch)
        established()
        sock.pipe(ch).pipe(sock)
        sock.resume()
      },
      (e: unknown) => {
        r.lastError = messageOf(e)
        sock.destroy()
      },
    )
  }

  /** The shared link for this tunnel, re-checked once connected: a link that was
   * still handshaking when strict PQ was switched on may turn out classical. */
  private async acquireLink(r: Running): Promise<TunnelClient> {
    for (let attempt = 0; attempt < 2; attempt++) {
      const l = this.link(r.def.serverId)
      l.users.add(r.def.id)
      r.link = l
      const client = await l.ready
      if (!this.deps.reuseAllowed || this.deps.reuseAllowed(client)) return client
      this.release(r)
      if (!this.current(r)) throw new Error('tunnel.cancelled')
    }
    throw new Error('tunnel.connection_lost')
  }

  private async listenLocal(r: Running): Promise<number> {
    const server = this.deps.listen(sock => this.accept(r, sock))
    r.server = server
    await new Promise<void>((ok, ko) => {
      server.once('error', (e: NodeJS.ErrnoException) => ko(new Error(LISTEN_ERRORS[e.code ?? ''] ?? e.message)))
      server.listen(r.def.bindPort, r.def.bindHost, ok)
    })
    server.on('error', () => {})
    if (!this.current(r)) {
      quietly(() => server.close())
      if (r.server === server) r.server = null
      throw new Error('tunnel.cancelled')
    }
    return (server.address() as AddressInfo).port
  }

  private unforward(r: Running): void {
    const client = r.link?.client
    if (r.def.type !== 'remote' || !client || r.boundPort == null || r.state !== 'active') return
    const bound = r.boundPort
    quietly(() => client.unforwardIn(r.def.bindHost, bound, () => {}))
  }

  private teardown(r: Running, state: TunnelStatus['state'], error?: string): void {
    if (r.server) quietly(() => r.server?.close())
    r.server = null
    this.unforward(r)
    for (const c of r.conns) closeBridge(c)
    r.conns.clear()
    this.release(r)
    Object.assign(r, { state, error: error || null, boundPort: null })
    if (state === 'stopped') this.running.delete(r.def.id)
    this.notify(r)
  }

  async start(raw: unknown): Promise<TunnelStatus> {
    const def = normalize(raw)
    const old = this.running.get(def.id)
    if (old && LIVE.includes(old.state)) return snapshot(old)
    const r: Running = {
      def,
      state: 'starting',
      error: null,
      conns: new Set(),
      pending: 0,
      server: null,
      boundPort: null,
      link: null,
    }
    this.running.set(def.id, r)
    this.notify(r)
    try {
      const client = await this.acquireLink(r)
      if (!this.current(r) || r.state !== 'starting') throw new Error('tunnel.cancelled')
      r.boundPort = def.type === 'remote' ? await forwardIn(client, def) : await this.listenLocal(r)
      if (!this.current(r)) {
        const bound = r.boundPort
        if (def.type === 'remote') quietly(() => client.unforwardIn(def.bindHost, bound, () => {}))
        throw new Error('tunnel.cancelled')
      }
      r.state = 'active'
      this.notify(r)
      return snapshot(r)
    } catch (e) {
      if (this.current(r)) this.teardown(r, 'error', messageOf(e))
      else this.release(r)
      throw e
    }
  }

  stop(id: string): void {
    const r = this.running.get(id)
    if (r) this.teardown(r, 'stopped')
  }

  states(): TunnelStatus[] {
    return [...this.running.values()].map(snapshot)
  }

  stopServer(serverId: string): void {
    for (const r of [...this.running.values()]) if (r.def.serverId === serverId) this.stop(r.def.id)
  }

  stopAll(): void {
    for (const id of [...this.running.keys()]) this.stop(id)
  }

  isRunning(id: string): boolean {
    const state = this.running.get(id)?.state
    return !!state && LIVE.includes(state)
  }
}

export const createTunnels = (deps: TunnelDeps): Tunnels => new Tunnels(deps)
