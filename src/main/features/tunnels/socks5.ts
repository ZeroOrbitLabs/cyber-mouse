// SOCKS5 (RFC 1928) for dynamic tunnels: no authentication, CONNECT only.
import type { Socket } from 'node:net'
import type { Duplex } from 'node:stream'

/** more than a handshake can hold */
const MAX_HANDSHAKE = 600
export const SOCKS_HANDSHAKE_TIMEOUT_MS = 30000
export const SOCKS_OPEN_TIMEOUT_MS = 30000
const reply = (code: number): Buffer => Buffer.from([5, code, 0, 1, 0, 0, 0, 0, 0, 0])
const OK = 0
const REFUSED = 5
const COMMAND_UNSUPPORTED = 7
const ADDRESS_UNSUPPORTED = 8

/** not enough bytes yet */
type More = 'more'
/** the client is answered (or, null, dropped) and the connection ends */
interface Refusal {
  refuse: Buffer | null
}
interface Request {
  host: string
  port: number
  /** bytes sent after the request: the first data for the target */
  rest: Buffer
}

/** greeting: version, then the authentication methods offered; "no authentication" (0) must be one of them */
function greeting(buf: Buffer): More | Refusal | { used: number } {
  if (buf.length < 2) return 'more'
  if (buf[0] !== 5) return { refuse: null }
  const n = buf.readUInt8(1)
  if (buf.length < 2 + n) return 'more'
  if (!buf.subarray(2, 2 + n).includes(0)) return { refuse: Buffer.from([5, 0xff]) }
  return { used: 2 + n }
}

const ipv6 = (b: Buffer): string => Array.from({ length: 8 }, (_, i) => b.readUInt16BE(i * 2).toString(16)).join(':')

/** the target address of a request (IPv4, domain name, IPv6) and where its port starts; null: unsupported */
function address(buf: Buffer): More | { host: string; at: number } | null {
  switch (buf[3]) {
    case 1:
      return buf.length < 10 ? 'more' : { host: [...buf.subarray(4, 8)].join('.'), at: 8 }
    case 3: {
      const n = buf.readUInt8(4)
      return buf.length < 7 + n ? 'more' : { host: buf.subarray(5, 5 + n).toString('utf8'), at: 5 + n }
    }
    case 4:
      return buf.length < 22 ? 'more' : { host: ipv6(buf.subarray(4, 20)), at: 20 }
    default:
      return null
  }
}

function request(buf: Buffer): More | Refusal | Request {
  if (buf.length < 5) return 'more'
  if (buf[0] !== 5) return { refuse: null }
  if (buf[1] !== 1) return { refuse: reply(COMMAND_UNSUPPORTED) }
  const target = address(buf)
  if (target === 'more') return 'more'
  if (!target) return { refuse: reply(ADDRESS_UNSUPPORTED) }
  return { host: target.host, port: buf.readUInt16BE(target.at), rest: buf.subarray(target.at + 2) }
}

/** the client's connection is bridged with the target once it is open */
function bridge(sock: Socket, open: Opener, { host, port, rest }: Request, openTimeoutMs: number): void {
  sock.pause()
  let settled = false
  const timer = setTimeout(() => {
    if (settled) return
    settled = true
    if (!sock.destroyed) sock.end(reply(REFUSED))
  }, openTimeoutMs)
  timer.unref?.()
  open(host, port).then(
    ch => {
      if (settled) {
        ch.destroy()
        return
      }
      settled = true
      clearTimeout(timer)
      sock.write(reply(OK))
      if (rest.length) ch.write(rest)
      sock.pipe(ch).pipe(sock)
      sock.resume()
    },
    () => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      if (!sock.destroyed) sock.end(reply(REFUSED))
    },
  )
}

export type Opener = (host: string, port: number) => Promise<Duplex>

export interface Socks5Options {
  handshakeTimeoutMs?: number
  openTimeoutMs?: number
}

/** Reads the handshake from the socket, then calls open(host, port); data flows once it resolves.
 * A client that never finishes the handshake is dropped; bytes pipelined after the request
 * are target data however many arrived in the same chunk. */
export function socks5(sock: Socket, open: Opener, options: Socks5Options = {}): void {
  let buf = Buffer.alloc(0)
  let greeted = false
  const timer = setTimeout(() => sock.destroy(), options.handshakeTimeoutMs ?? SOCKS_HANDSHAKE_TIMEOUT_MS)
  timer.unref?.()
  const stop = ({ refuse }: Refusal): void => {
    clearTimeout(timer)
    sock.removeListener('data', onData)
    if (refuse) sock.end(refuse)
    else sock.destroy()
  }
  const onData = (chunk: Buffer): void => {
    buf = Buffer.concat([buf, chunk])
    if (!greeted) {
      const g = greeting(buf)
      if (g === 'more') {
        if (buf.length > MAX_HANDSHAKE) stop({ refuse: null })
        return
      }
      if ('refuse' in g) return stop(g)
      buf = buf.subarray(g.used)
      sock.write(Buffer.from([5, 0]))
      greeted = true
    }
    const r = request(buf)
    if (r === 'more') {
      if (buf.length > MAX_HANDSHAKE) stop({ refuse: null })
      return
    }
    if ('refuse' in r) return stop(r)
    clearTimeout(timer)
    sock.removeListener('data', onData)
    bridge(sock, open, r, options.openTimeoutMs ?? SOCKS_OPEN_TIMEOUT_MS)
  }
  sock.once('close', () => clearTimeout(timer))
  sock.on('data', onData)
}
