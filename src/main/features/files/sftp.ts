// Typed calls on a file access (ssh2's SFTP, or a storage back-end speaking the same interface), plus the
// bounded pipelining every tree walk shares: many small requests in flight hide the round-trip time, but an
// unbounded fan-out (one stat per symlink in a huge folder, say) would swamp the server and this process.
import fs from 'node:fs'
import { posix } from 'node:path'
import { pipeline } from 'node:stream/promises'
import { byteCap } from '../storage/sftp-over'
import type { FileAccess } from '../../core/connections'
import { call } from '../../core/shell'

export interface FileStat {
  mode: number
  modeKnown?: boolean
  size: number
  mtime: number | Date
  uid: number
  gid: number
  isDirectory(): boolean
  isSymbolicLink?(): boolean
}

export interface DirEntry {
  filename: string
  longname: string
  attrs: { mode: number; size: number; mtime: number; uid: number; gid: number }
}

const TYPE_MASK = 0o170000
export const S_IFDIR = 0o040000
export const S_IFLNK = 0o120000
export const fileType = (mode: number): number => mode & TYPE_MASK

export const stat = (files: FileAccess, path: string): Promise<FileStat> => call(files, 'stat', path)
export const lstat = (files: FileAccess, path: string): Promise<FileStat> => call(files, 'lstat', path)

/** lstat-based: a broken symbolic link still occupies its name */
export const exists = (files: FileAccess, path: string): Promise<boolean> =>
  lstat(files, path).then(
    () => true,
    () => false,
  )

export const isDirectory = (files: FileAccess, path: string): Promise<boolean> =>
  stat(files, path).then(
    st => st.isDirectory(),
    () => false,
  )

/** The entries of a folder, without "." and "..". */
export async function readdir(files: FileAccess, path: string): Promise<DirEntry[]> {
  const entries = await call<DirEntry[]>(files, 'readdir', path)
  return entries.filter(e => e.filename !== '.' && e.filename !== '..')
}

/** Small metadata requests (stat, readdir, unlink…) pipelined on the one SFTP channel. */
export const SFTP_META_PARALLEL = 16
/** Whole-file downloads pipelined at once; each one already pipelines its own chunks (see below). */
export const SFTP_TRANSFER_PARALLEL = 4

/*
 * Transfer chunking, larger than ssh2's defaults but kept well inside the packet limits servers enforce:
 * fastGet/fastPut default to 64 requests of 32 KiB, a read stream to a 64 KiB high-water mark and a write
 * stream to Node's 16 KiB. 64 KiB chunks at 32 in flight keep the same 2 MiB buffer ssh2 already allocates
 * (and the SSH channel window) with half the requests. Packet safety does not rest on these numbers alone:
 * ssh2 itself caps every READ and splits every WRITE at the server's negotiated limit (256 KiB for OpenSSH,
 * about 32 KiB otherwise, or the limits extension), so a larger buffer only means fewer, fuller requests.
 * Streams buffer 128 KiB so a write stream can batch (_writev) instead of waiting for each chunk's
 * acknowledgement.
 */
export const SFTP_CHUNK_BYTES = 64 * 1024
export const SFTP_FAST_CONCURRENCY = 32
export const SFTP_STREAM_BYTES = 128 * 1024

export interface StreamOptions {
  highWaterMark?: number
  [option: string]: unknown
}

/** Stream options with the larger buffer, unless the caller chose its own (capped at one safe packet). */
export function streamOptions(options: StreamOptions | string | undefined): StreamOptions {
  const base: StreamOptions = typeof options === 'string' ? { encoding: options } : { ...options }
  const chosen = base.highWaterMark
  base.highWaterMark =
    typeof chosen === 'number' && Number.isFinite(chosen) && chosen > 0
      ? Math.min(Math.floor(chosen), SFTP_STREAM_BYTES)
      : SFTP_STREAM_BYTES
  return base
}

export interface TransferOptions {
  concurrency?: number
  chunkSize?: number
  [option: string]: unknown
}

/** fastGet/fastPut options with the larger chunking, unless the caller chose its own (within safe bounds). */
export function transferOptions(options: TransferOptions | undefined): TransferOptions {
  const bounded = (value: number | undefined, fallback: number, max: number): number =>
    typeof value === 'number' && Number.isFinite(value) && value > 0 ? Math.min(Math.floor(value), max) : fallback
  return {
    ...options,
    concurrency: bounded(options?.concurrency, SFTP_FAST_CONCURRENCY, 64),
    chunkSize: bounded(options?.chunkSize, SFTP_CHUNK_BYTES, SFTP_STREAM_BYTES),
  }
}

/**
 * `items.map(fn)` with at most `limit` calls in flight, results in input order. The first failure stops new
 * work from starting; calls already in flight settle before the error is thrown, so nothing is left running
 * behind the caller's back.
 */
export async function mapBounded<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length)
  let next = 0
  let failure: { error: unknown } | undefined
  const worker = async (): Promise<void> => {
    while (!failure && next < items.length) {
      const index = next++
      try {
        results[index] = await fn(items[index] as T, index)
      } catch (error) {
        failure ??= { error }
      }
    }
  }
  const workers = Math.max(1, Math.min(Math.floor(limit) || 1, items.length))
  await Promise.all(Array.from({ length: workers }, worker))
  if (failure) throw failure.error
  return results
}

/**
 * A shared cap on requests in flight across a whole tree walk, where `mapBounded` per folder would multiply
 * (16 children each fanning out to 16 more). Only the request itself holds a slot — never the wait for
 * children — so a deep tree cannot deadlock against its own queue.
 */
export class BoundedPool {
  private active = 0
  private readonly waiting: Array<() => void> = []

  constructor(private readonly limit: number) {}

  async run<T>(fn: () => Promise<T>): Promise<T> {
    if (this.active >= Math.max(1, this.limit)) await new Promise<void>(resolve => this.waiting.push(resolve))
    else this.active++
    try {
      return await fn()
    } finally {
      const next = this.waiting.shift()
      if (next) next()
      else this.active--
    }
  }
}

/**
 * The path of an entry a server listed inside `dir`, or null when the name is not a plain entry name. A
 * hostile or broken server answering "../elsewhere" or "a/b" must not steer a recursive delete, chmod or
 * download outside the folder the user picked. Backslashes are refused too: a Windows-backed server treats
 * them as separators, and a POSIX name containing one is rarer than the escape it could hide.
 */
export function safeChildPath(dir: string, name: string): string | null {
  if (!name || name === '.' || name === '..' || name.includes('/') || name.includes('\\') || name.includes('\0'))
    return null
  return posix.join(dir, name)
}

/** Tree walks stop here instead of recursing/listing without bound. */
export const MAX_TREE_DEPTH = 64
export const MAX_TREE_ENTRIES = 200000

export interface DownloadCap {
  maxBytes: number
  /** creation mode of the local file (default 0600) */
  mode?: number
  /** no bytes for this long aborts the download */
  inactivityMs?: number
  /** a byte budget shared by parallel downloads of one job */
  shared?: { left: number }
}

/**
 * Downloads one file through a stream with a hard byte cap and an inactivity
 * deadline, instead of fastGet trusting the size the server announced.
 * A partial file is removed on failure.
 */
export async function downloadCapped(
  files: FileAccess,
  remote: string,
  local: string,
  { maxBytes, mode = 0o600, inactivityMs = 120000, shared }: DownloadCap,
): Promise<void> {
  const reader = files.createReadStream(remote)
  const writer = fs.createWriteStream(local, { mode })
  let timer: NodeJS.Timeout | undefined
  let stall: (error: Error) => void = () => {}
  const stalled = new Promise<never>((_resolve, reject) => (stall = reject))
  const arm = (): void => {
    if (timer) clearTimeout(timer)
    timer = setTimeout(() => {
      const error = new Error('Download stalled: no data received')
      reader.destroy(error)
      writer.destroy(error)
      stall(error)
    }, inactivityMs)
    timer.unref?.()
  }
  arm()
  reader.on('data', arm)
  try {
    await Promise.race([pipeline(reader, byteCap(maxBytes, shared), writer), stalled])
  } catch (error) {
    await fs.promises.rm(local, { force: true }).catch(() => {})
    throw error
  } finally {
    if (timer) clearTimeout(timer)
  }
}
