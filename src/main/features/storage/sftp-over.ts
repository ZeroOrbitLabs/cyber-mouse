// A storage backend behind the callback API of an ssh2 SFTP session, so that the file explorer, the transfers and
// the editing work unchanged on every protocol.
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { PassThrough, Transform, type Readable, Writable } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import type { Backend, Entry, Stat } from './backend'

const posix = path.posix
const norm = (p: string) => posix.resolve('/', p)

/** stream buffering, matching the SFTP wrapper's chunking instead of Node's 16 KiB write default */
const BUFFER_BYTES = 128 * 1024
const bufferOf = (options: { highWaterMark?: number }): number =>
  typeof options.highWaterMark === 'number' && Number.isFinite(options.highWaterMark) && options.highWaterMark > 0
    ? Math.min(Math.floor(options.highWaterMark), BUFFER_BYTES)
    : BUFFER_BYTES

type Callback<T> = (error: Error | null, value?: T) => void

/** an async function as a Node-style callback one */
function callback<A extends unknown[], T>(fn: (...args: A) => Promise<T>) {
  return (...args: [...A, Callback<T>]): void => {
    const done = args.pop() as Callback<T>
    fn(...(args as unknown as A)).then(value => done(null, value), done)
  }
}

export interface Attributes {
  size: number
  /** seconds, as SFTP gives them */
  mtime: number
  mode: number
  modeKnown?: boolean
  uid: number
  gid: number
  isDirectory(): boolean
  isFile(): boolean
  isSymbolicLink(): boolean
}

function typeBits(e: Stat): number {
  if (e.link) return 0o120000
  return e.dir ? 0o40000 : 0o100000
}
const attrs = (e: Stat): Attributes => ({
  ...{ size: e.size || 0, mtime: Math.floor((e.mtime || 0) / 1000), uid: 0, gid: 0 },
  mode: typeBits(e) | (e.mode ?? (e.dir ? 0o755 : 0o644)),
  // a synthesized mode must not travel as a real source mode in a transfer
  modeKnown: e.mode !== undefined,
  isDirectory: () => !!e.dir && !e.link,
  isFile: () => !e.dir && !e.link,
  isSymbolicLink: () => !!e.link,
})

/** Counts bytes and fails past the cap: a server that lies about size cannot fill the disk. */
export function byteCap(maxBytes: number, shared?: { left: number }): Transform {
  let seen = 0
  return new Transform({
    transform(chunk: Buffer, _encoding, next) {
      seen += chunk.length
      if (shared) shared.left -= chunk.length
      if (seen > maxBytes || (shared && shared.left < 0)) next(new Error(`Download exceeds the ${maxBytes}-byte limit`))
      else next(null, chunk)
    },
  })
}

/** longname follows the `ls -l` layout (owner and group in columns 3 and 4) when the server reports them */
const longname = (e: Entry) =>
  e.user ? `${e.dir ? 'd' : '-'}--------- 1 ${e.user} ${e.group || e.user} ${e.size || 0} Jan 1 00:00 ${e.name}` : ''

/** uploads as the data arrives */
function streamingWriter(
  be: Backend & Required<Pick<Backend, 'putStream'>>,
  p: string,
  start: number,
  options: { highWaterMark: number; mode?: number },
): Writable {
  const { highWaterMark, mode } = options
  const pass = new PassThrough({ highWaterMark })
  const sent = be.putStream(p, pass, start, mode)
  sent.catch(() => {})
  const writer = new Writable({
    highWaterMark,
    write: (chunk, _encoding, next) => (pass.write(chunk) ? next() : pass.once('drain', next)),
    final: cb => {
      pass.end()
      sent.then(() => cb(), cb)
    },
    destroy: (error, cb) => {
      pass.destroy(error || undefined)
      cb(error)
    },
  })
  sent.catch((error: Error) => writer.destroy(error))
  return writer
}

/** staged uploads in flight, per backend and path: a retry waits for the old
 * upload (and its cleanup) instead of racing it */
const stagedPending = new WeakMap<Backend, Map<string, Promise<void>>>()

/** only a positively identified not-found counts as absent; any other stat
 * failure is "unknown" and the target must never be removed */
const targetAbsent = (be: Backend, p: string): Promise<boolean> =>
  be.stat(p).then(
    () => false,
    (error: { code?: string | number; status?: number; message?: string }) =>
      error.code === 'ENOENT' ||
      error.code === 404 ||
      error.status === 404 ||
      /not found|no such/i.test(error.message ?? ''),
  )

/** the others need a known size: the stream is staged in a temporary file and sent on finish */
function stagedWriter(be: Backend, p: string, highWaterMark: number, mode?: number): Writable & { staged: boolean } {
  const tmp = path.join(os.tmpdir(), 'cyberdog-up-' + crypto.randomUUID())
  const file = fs.createWriteStream(tmp, { highWaterMark, mode: 0o600 })
  const cleanup = () => fs.rm(tmp, { force: true }, () => {})
  let destroyed = false
  let uploading = false
  const upload = async (): Promise<void> => {
    // only a target known to have been absent may be removed after an abort;
    // an existing file is the user's and stays, whatever putFile did
    const wasAbsent = await targetAbsent(be, p)
    if (destroyed) throw new Error('Upload aborted')
    try {
      await be.putFile(p, tmp)
    } catch (error) {
      if (destroyed && wasAbsent) await be.remove?.(p).catch(() => {})
      throw error
    }
    if (destroyed && wasAbsent) await be.remove?.(p).catch(() => {})
    else if (!destroyed && mode !== undefined) await be.chmod?.(p, mode).catch(() => {})
  }
  const send = async (cb: (error?: Error | null) => void) => {
    uploading = true
    const pending = stagedPending.get(be) ?? new Map<string, Promise<void>>()
    stagedPending.set(be, pending)
    const previous = pending.get(p)
    let settle: () => void = () => {}
    const mine = new Promise<void>(resolve => (settle = resolve))
    pending.set(p, mine)
    try {
      await previous
      if (destroyed) throw new Error('Upload aborted')
      await upload()
      cb()
    } catch (error) {
      cb(error as Error)
    } finally {
      settle()
      if (pending.get(p) === mine) pending.delete(p)
      cleanup()
    }
  }
  const writer = new Writable({
    highWaterMark,
    write: (chunk, _encoding, next) => (file.write(chunk) ? next() : file.once('drain', next)),
    final: cb =>
      file.end((error?: Error | null) =>
        error || destroyed ? cb(error ?? new Error('Upload aborted')) : void send(cb),
      ),
    destroy: (error, cb) => {
      destroyed = true
      file.destroy()
      if (!uploading) cleanup()
      cb(error)
    },
  }) as Writable & { staged: boolean }
  writer.staged = true
  file.on('error', error => writer.destroy(error))
  return writer
}

export interface StreamOptions {
  start?: number
  highWaterMark?: number
  /** creation mode for a write stream (already sanitized by the caller) */
  mode?: number
  /** byte cap for fastGet */
  maxBytes?: number
  [option: string]: unknown
}

export interface SftpFacade {
  [method: string]: unknown
  end(): void
  createReadStream(p: string, options?: StreamOptions): Readable
  createWriteStream(p: string, options?: StreamOptions): Writable
  canResume: { read: boolean; write: boolean }
}

async function writeFile(be: Backend, p: string, data: Buffer | string, flag?: string): Promise<void> {
  const exists = () =>
    be.stat(norm(p)).then(
      () => true,
      () => false,
    )
  if (flag === 'wx' && (await exists())) throw Object.assign(new Error('File exists: ' + p), { code: 'EEXIST' })
  await be.put(norm(p), Buffer.from(data))
}

export function sftpOver(be: Backend): SftpFacade {
  const stat = callback(async (p: string) => attrs(await be.stat(norm(p))))
  const lstat = be.lstat ? callback(async (p: string) => attrs((await be.lstat?.(norm(p))) as Stat)) : stat
  const readdir = callback(async (p: string) =>
    (await be.list(norm(p))).map(e => ({ filename: e.name, longname: longname(e), attrs: attrs(e) })),
  )
  const chmod = be.chmod?.bind(be)
  return {
    end: () => void be.close?.(),
    realpath: callback(async (p: string) => norm(p)),
    ...{ stat, lstat, readdir },
    ...(chmod ? { chmod: callback((p: string, mode: number) => chmod(norm(p), mode)) } : {}),
    mkdir: callback((p: string, mode?: number | { mode?: number }) =>
      be.mkdir(norm(p), typeof mode === 'number' ? mode : mode?.mode),
    ),
    rmdir: callback((p: string) => be.remove(norm(p), true)),
    unlink: callback((p: string) => be.remove(norm(p), false)),
    rename: callback((a: string, b: string) => be.move(norm(a), norm(b))),
    writeFile(p: string, data: Buffer | string, options: { flag?: string } | Callback<void>, cb?: Callback<void>) {
      const done = (cb ?? options) as Callback<void>
      const flag = typeof options === 'function' ? undefined : options.flag
      writeFile(be, p, data, flag).then(() => done(null), done)
    },
    // the transfer options ssh2 understands (concurrency, chunkSize) are accepted and ignored here: the
    // back-end moves the file its own way, only the local side gets the larger buffer
    fastGet: callback(async (remote: string, local: string, options?: StreamOptions) => {
      const source = await be.get(norm(remote))
      const sink = fs.createWriteStream(local, { highWaterMark: BUFFER_BYTES, mode: options?.mode ?? 0o600 })
      if (options?.maxBytes !== undefined) await pipeline(source, byteCap(options.maxBytes), sink)
      else await pipeline(source, sink)
    }),
    fastPut: callback((local: string, remote: string, _options?: unknown) => be.putFile(norm(remote), local)),
    /** start: byte offset (resume); backends that cannot start mid-file are not asked to (see canResume) */
    createReadStream(p: string, options: StreamOptions = {}) {
      const out = new PassThrough({ highWaterMark: bufferOf(options) })
      be.get(norm(p), options.start || 0).then(
        res => {
          res.on('error', error => out.destroy(error))
          res.pipe(out)
        },
        (error: Error) => out.destroy(error),
      )
      return out
    },
    /** continuing a transfer: reads can restart anywhere; writes only where the backend appends to a partial file */
    canResume: { read: true, write: !!be.resumableWrite },
    createWriteStream(p: string, options: StreamOptions = {}) {
      if (be.putStream)
        return streamingWriter(be as Backend & Required<Pick<Backend, 'putStream'>>, norm(p), options.start || 0, {
          highWaterMark: bufferOf(options),
          mode: options.mode,
        })
      return stagedWriter(be, norm(p), bufferOf(options), options.mode)
    },
  }
}
