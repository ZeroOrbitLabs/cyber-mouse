// A short-lived cache of folder listings, one per file connection, and the wrapper that keeps it honest:
// every mutation made through the connection (create, delete, rename, upload, chmod…) drops the listings it
// could have changed, and the same wrapper gives ssh2's streams and fast transfers their larger chunking
// (see sftp.ts) no matter which feature drives them — explorer, transfers, editor, external edit.
import { posix } from 'node:path'
import type { FileEntry } from '@shared/files/types'
import type { FileAccess } from '../../core/connections'
import { streamOptions, transferOptions, type StreamOptions, type TransferOptions } from './sftp'

/** Long enough to make Back / folder-hopping instant, short enough that another client's change shows soon. */
export const FOLDER_CACHE_TTL_MS = 5000
const FOLDER_CACHE_MAX = 128

interface CachedFolder {
  entries: FileEntry[]
  expires: number
}

export interface FolderCacheOptions {
  ttlMs?: number
  maxEntries?: number
  now?: () => number
  /** off for the local disk: the OS changes it behind our back and listing it is already cheap */
  enabled?: boolean
}

const clone = (entries: FileEntry[]): FileEntry[] => entries.map(entry => ({ ...entry }))

/** One key per folder however the path was spelled ("a//b/", "a/./b" and "a/b" are the same folder). */
export function folderKey(path: string): string {
  const normalized = posix.normalize(path || '.')
  return normalized.length > 1 ? normalized.replace(/\/+$/, '') : normalized
}

export class FolderCache {
  private readonly folders = new Map<string, CachedFolder>()
  private readonly inFlight = new Map<string, { epoch: number; request: Promise<FileEntry[]> }>()
  private readonly ttlMs: number
  private readonly maxEntries: number
  private readonly now: () => number
  /** bumped by every invalidation: a listing already in flight must not re-cache what a mutation just dropped */
  private epoch = 0
  private lastPath: string | null = null
  private enabled: boolean

  constructor(options: FolderCacheOptions = {}) {
    this.ttlMs = options.ttlMs ?? FOLDER_CACHE_TTL_MS
    this.maxEntries = options.maxEntries ?? FOLDER_CACHE_MAX
    this.now = options.now ?? Date.now
    this.enabled = options.enabled ?? true
  }

  setEnabled(enabled: boolean): void {
    this.enabled = enabled
    if (!enabled) this.clear()
  }

  /**
   * The listing of `path`, from the cache when it is fresh. Listing the folder that was listed last is how a
   * manual refresh arrives (the IPC contract has no separate refresh flag), so that always re-reads the
   * server and replaces the cached copy; returning to a folder seen moments ago — Back, a breadcrumb, the
   * other pane — is served from the cache. Concurrent listings of one folder share a single round trip.
   */
  async load(path: string, loader: () => Promise<FileEntry[]>): Promise<FileEntry[]> {
    const key = folderKey(path)
    const pending = this.inFlight.get(key)
    // a listing started before a mutation is never handed to a caller that arrived after it
    if (pending && pending.epoch === this.epoch) return clone(await pending.request)
    if (this.enabled && key !== this.lastPath) {
      const cached = this.fresh(key)
      if (cached) {
        this.lastPath = key
        return cached
      }
    }
    this.lastPath = key
    const epoch = this.epoch
    const request = (async () => {
      const entries = await loader()
      if (this.enabled && epoch === this.epoch) this.store(key, entries)
      return entries
    })()
    const flight = { epoch, request }
    this.inFlight.set(key, flight)
    try {
      return clone(await request)
    } finally {
      if (this.inFlight.get(key) === flight) this.inFlight.delete(key)
    }
  }

  /** Drops one folder's listing, and with `subtree` every cached folder below it (a rename or a delete). */
  invalidate(path: string, subtree = false): void {
    this.epoch++
    const key = folderKey(path)
    // a relative path could mean any cached folder (the session's working directory is not known here)
    if (!key.startsWith('/')) {
      this.folders.clear()
      return
    }
    this.folders.delete(key)
    if (!subtree) return
    const prefix = key === '/' ? '/' : key + '/'
    for (const cached of [...this.folders.keys()]) if (cached.startsWith(prefix)) this.folders.delete(cached)
  }

  /** Drops the listing of the folder holding `path`: what a create, delete, rename or upload changes. */
  invalidateParent(path: string): void {
    this.invalidate(posix.dirname(folderKey(path)))
  }

  clear(): void {
    this.epoch++
    this.folders.clear()
    this.lastPath = null
  }

  private fresh(key: string): FileEntry[] | null {
    const cached = this.folders.get(key)
    if (!cached) return null
    if (cached.expires <= this.now()) {
      this.folders.delete(key)
      return null
    }
    // most recently used last, so eviction drops the folders nobody returns to
    this.folders.delete(key)
    this.folders.set(key, cached)
    return clone(cached.entries)
  }

  private store(key: string, entries: FileEntry[]): void {
    this.folders.delete(key)
    this.folders.set(key, { entries: clone(entries), expires: this.now() + this.ttlMs })
    while (this.folders.size > this.maxEntries) {
      const oldest = this.folders.keys().next().value as string
      this.folders.delete(oldest)
    }
  }
}

/** Keyed by the connection's file access itself: two servers can never see each other's listings. */
const caches = new WeakMap<object, FolderCache>()

export function folderCacheFor(files: FileAccess): FolderCache {
  let cache = caches.get(files)
  if (!cache) {
    cache = new FolderCache()
    caches.set(files, cache)
  }
  return cache
}

export const invalidateFolder = (files: FileAccess, path: string, subtree = false): void =>
  folderCacheFor(files).invalidate(path, subtree)

export const invalidateParentOf = (files: FileAccess, path: string): void =>
  folderCacheFor(files).invalidateParent(path)

type AnyFunction = (...args: unknown[]) => unknown

interface StreamLike {
  once(event: string, listener: () => void): unknown
}

const isStream = (value: unknown): value is StreamLike => !!value && typeof (value as StreamLike).once === 'function'

type Invalidate = (args: unknown[]) => void

/** an open() mode that creates or changes the file (string flags, or ssh2's numeric OPEN_MODE bits) */
const isWritingMode = (mode: unknown): boolean =>
  typeof mode === 'string' ? /[wa+]/.test(mode) : typeof mode === 'number' && (mode & 0x1e) !== 0

/** what each mutating method drops, by the argument holding the path it changes */
function mutationsFor(cache: FolderCache): Record<string, Invalidate> {
  const parent = (args: unknown[], index: number): void => {
    if (typeof args[index] === 'string') cache.invalidateParent(args[index])
  }
  const subtree = (args: unknown[], index: number): void => {
    if (typeof args[index] !== 'string') return
    cache.invalidateParent(args[index])
    cache.invalidate(args[index], true)
  }
  return {
    mkdir: args => parent(args, 0),
    rmdir: args => subtree(args, 0),
    unlink: args => parent(args, 0),
    rename: args => {
      subtree(args, 0)
      subtree(args, 1)
    },
    writeFile: args => parent(args, 0),
    appendFile: args => parent(args, 0),
    symlink: args => parent(args, 1),
    chmod: args => parent(args, 0),
    chown: args => parent(args, 0),
    utimes: args => parent(args, 0),
    setstat: args => parent(args, 0),
    fastPut: args => parent(args, 1),
    ext_openssh_rename: args => {
      subtree(args, 0)
      subtree(args, 1)
    },
    ext_openssh_hardlink: args => parent(args, 1),
    ext_openssh_lsetstat: args => parent(args, 0),
  }
}

/** calls `fn`, dropping the affected listings once its callback fires (or at once when it has none) */
function settling(fn: AnyFunction, invalidate: Invalidate): AnyFunction {
  return (...args) => {
    const last = args[args.length - 1]
    if (typeof last !== 'function') {
      // writeFile/appendFile may be called without a callback: give them one so the drop still waits
      try {
        return fn(...args, () => invalidate(args))
      } catch (error) {
        invalidate(args)
        throw error
      }
    }
    const callback = last as AnyFunction
    args[args.length - 1] = (...results: unknown[]) => {
      invalidate(args)
      return callback(...results)
    }
    return fn(...args)
  }
}

function wrapWriteStream(cache: FolderCache, bound: AnyFunction): AnyFunction {
  return (path, options) => {
    const stream = bound(path, streamOptions(options as StreamOptions | string | undefined))
    if (typeof path === 'string') {
      cache.invalidateParent(path)
      if (isStream(stream)) {
        const drop = () => cache.invalidateParent(path)
        stream.once('finish', drop)
        stream.once('error', drop)
        stream.once('close', drop)
      }
    }
    return stream
  }
}

function wrapTransfer(bound: AnyFunction): AnyFunction {
  return (...args) => {
    const [source, destination, options, callback] = args
    const chosen = typeof options === 'function' ? undefined : (options as TransferOptions | undefined)
    const done = typeof options === 'function' ? options : callback
    return bound(source, destination, transferOptions(chosen), done)
  }
}

interface WrapContext {
  cache: FolderCache
  target: Record<string | symbol, unknown>
  mutations: Record<string, Invalidate>
  /** handles opened for writing through the wrapper, so write/close can drop the right listing */
  writeHandles: Map<object, string>
}

/** handle-based calls that change the file behind the handle */
const HANDLE_METHODS = new Set(['write', 'close', 'fchmod', 'fchown', 'fsetstat', 'futimes'])

function wrapOpen({ cache, writeHandles }: WrapContext, bound: AnyFunction): AnyFunction {
  return (...args) => {
    const last = args[args.length - 1]
    const callback = (typeof last === 'function' ? last : () => {}) as AnyFunction
    args[args.length - 1] = (error: unknown, handle: unknown, ...rest: unknown[]) => {
      if (isWritingMode(args[1]) && typeof args[0] === 'string') {
        cache.invalidateParent(args[0])
        if (!error && handle && typeof handle === 'object') writeHandles.set(handle, args[0])
      }
      return callback(error, handle, ...rest)
    }
    return bound(...args)
  }
}

function wrapMethod(context: WrapContext, name: string, fn: AnyFunction): AnyFunction {
  const { cache, target, mutations, writeHandles } = context
  const bound = fn.bind(target) as AnyFunction
  if (name === 'createReadStream')
    return (path, options) => bound(path, streamOptions(options as StreamOptions | string | undefined))
  if (name === 'createWriteStream') return wrapWriteStream(cache, bound)
  if (name === 'fastGet') return wrapTransfer(bound)
  if (name === 'open') return wrapOpen(context, bound)
  if (HANDLE_METHODS.has(name))
    return settling(bound, args => {
      const path = args[0] && typeof args[0] === 'object' ? writeHandles.get(args[0]) : undefined
      if (!path) return
      if (name === 'close') writeHandles.delete(args[0] as object)
      cache.invalidateParent(path)
    })
  if (name === 'end')
    return (...args) => {
      cache.clear()
      return bound(...args)
    }
  const invalidate = mutations[name]
  if (!invalidate) return bound
  return settling(name === 'fastPut' ? wrapTransfer(bound) : bound, invalidate)
}

const ENHANCED = Symbol('cyber-mouse.enhanced-file-access')

/**
 * Wraps a connection's file access (ssh2's SFTPWrapper or a storage facade): mutations invalidate the folder
 * cache when they settle — success or failure, since a failed upload may still have left a partial file —
 * and streams / fast transfers get the larger chunking. Everything else is forwarded bound to the original,
 * and a method the back-end does not have stays absent, so feature checks (`if (!access.symlink)`) hold.
 */
export function enhanceFileAccess(files: FileAccess, options: { folderCache?: boolean } = {}): FileAccess {
  if ((files as unknown as Record<symbol, unknown>)[ENHANCED]) return files
  const cache = folderCacheFor(files)
  if (options.folderCache === false) cache.setEnabled(false)
  const target = files as unknown as Record<string | symbol, unknown>
  const mutations = mutationsFor(cache)
  const writeHandles = new Map<object, string>()
  const wrappers = new Map<string | symbol, unknown>()
  const proxy = new Proxy(target, {
    get(object, property) {
      if (property === ENHANCED) return true
      const value = Reflect.get(object, property, object)
      // only methods are wrapped (and kept, so identity holds); data is read fresh, the session mutates it
      if (typeof value !== 'function') return value
      if (!wrappers.has(property))
        wrappers.set(
          property,
          wrapMethod({ cache, target, mutations, writeHandles }, String(property), value as AnyFunction),
        )
      return wrappers.get(property)
    },
    set(object, property, value) {
      wrappers.delete(property)
      return Reflect.set(object, property, value, object)
    },
  })
  // the cache is reachable through the wrapper and the original alike
  caches.set(proxy, cache)
  return proxy as unknown as FileAccess
}
