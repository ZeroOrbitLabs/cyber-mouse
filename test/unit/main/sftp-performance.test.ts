// SFTP pipelining and the folder cache: bounded parallel stat/readdir, larger safe transfer chunking, and a
// short-TTL listing cache that mutations and manual refresh invalidate.
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { PassThrough, Readable, type Writable } from 'node:stream'
import { describe, expect, it, vi } from 'vitest'

vi.mock('electron', () => ({
  ipcMain: { handle: () => {}, on: () => {} },
  nativeImage: { createFromPath: () => ({}) },
  shell: { trashItem: async () => {}, openPath: async () => '' },
  clipboard: { writeText: () => {} },
}))

import { listDirectory } from '../../../src/main/features/files/browse'
import { DragCache } from '../../../src/main/features/files/drag-out'
import {
  enhanceFileAccess,
  FolderCache,
  folderCacheFor,
  folderKey,
} from '../../../src/main/features/files/folder-cache'
import { removeTree } from '../../../src/main/features/files/remove'
import { chmodTree, selectionInfo } from '../../../src/main/features/files/selection-info'
import {
  BoundedPool,
  mapBounded,
  safeChildPath,
  SFTP_CHUNK_BYTES,
  SFTP_FAST_CONCURRENCY,
  SFTP_META_PARALLEL,
  SFTP_STREAM_BYTES,
  streamOptions,
  transferOptions,
} from '../../../src/main/features/files/sftp'
import { sftpOver } from '../../../src/main/features/storage/sftp-over'

const delay = (ms: number) => new Promise(resolve => setTimeout(resolve, ms))
const entry = (name: string) => ({
  name,
  size: 1,
  mtime: 0,
  mode: 0o644,
  uid: 0,
  gid: 0,
  owner: 0,
  group: 0,
  isDir: false,
  isLink: false,
})

describe('bounded pipelining', () => {
  it('mapBounded caps concurrency and keeps input order', async () => {
    let active = 0
    let peak = 0
    const results = await mapBounded([30, 5, 20, 1, 10, 15, 25], 3, async ms => {
      peak = Math.max(peak, ++active)
      await delay(ms)
      active--
      return ms * 2
    })
    expect(results).toEqual([60, 10, 40, 2, 20, 30, 50])
    expect(peak).toBe(3)
  })

  it('mapBounded stops starting work after a failure and settles what is in flight', async () => {
    const started: number[] = []
    let settled = 0
    await expect(
      mapBounded([0, 1, 2, 3, 4], 2, async index => {
        started.push(index)
        await delay(index === 0 ? 1 : 20)
        settled++
        if (index === 0) throw new Error('boom')
        return index
      }),
    ).rejects.toThrow('boom')
    expect(started).toEqual([0, 1])
    expect(settled).toBe(2)
  })

  it('BoundedPool caps a whole tree walk, not just one folder', async () => {
    const pool = new BoundedPool(4)
    let active = 0
    let peak = 0
    const leaf = () =>
      pool.run(async () => {
        peak = Math.max(peak, ++active)
        await delay(5)
        active--
      })
    // three levels of fan-out through one pool: per-folder bounds would allow 64 at once
    const walk = async (depth: number): Promise<void> => {
      await leaf()
      if (depth) await Promise.all([walk(depth - 1), walk(depth - 1), walk(depth - 1), walk(depth - 1)])
    }
    await walk(2)
    expect(peak).toBeLessThanOrEqual(4)
  })

  it('safeChildPath refuses names that would leave the folder', () => {
    expect(safeChildPath('/srv/dir', 'file.txt')).toBe('/srv/dir/file.txt')
    for (const name of ['', '.', '..', '../secret', 'a/b', '/etc/passwd', 'a\0b', '..\\secret', 'a\\b'])
      expect(safeChildPath('/srv/dir', name)).toBeNull()
  })
})

describe('transfer chunking', () => {
  it('is larger than ssh2 defaults and stays inside one safe packet', () => {
    expect(SFTP_CHUNK_BYTES).toBe(64 * 1024)
    expect(SFTP_FAST_CONCURRENCY * SFTP_CHUNK_BYTES).toBe(2 * 1024 * 1024) // ssh2's own buffer, half the requests
    expect(SFTP_STREAM_BYTES).toBeLessThan(256 * 1024) // OpenSSH's maximum SFTP packet, header included
    expect(transferOptions(undefined)).toEqual({ concurrency: 32, chunkSize: 64 * 1024 })
    expect(streamOptions(undefined).highWaterMark).toBe(SFTP_STREAM_BYTES)
  })

  it('keeps caller choices but caps unsafe ones', () => {
    expect(transferOptions({ concurrency: 8, chunkSize: 1024, step: 'x' })).toEqual({
      concurrency: 8,
      chunkSize: 1024,
      step: 'x',
    })
    expect(transferOptions({ concurrency: 10000, chunkSize: 64 * 1024 * 1024 })).toEqual({
      concurrency: 64,
      chunkSize: SFTP_STREAM_BYTES,
    })
    expect(transferOptions({ concurrency: 0, chunkSize: Number.NaN })).toEqual({
      concurrency: SFTP_FAST_CONCURRENCY,
      chunkSize: SFTP_CHUNK_BYTES,
    })
    expect(streamOptions({ highWaterMark: 4096, start: 7 })).toEqual({ highWaterMark: 4096, start: 7 })
    expect(streamOptions({ highWaterMark: 1 << 30 }).highWaterMark).toBe(SFTP_STREAM_BYTES)
    expect(streamOptions('utf8')).toEqual({ encoding: 'utf8', highWaterMark: SFTP_STREAM_BYTES })
  })
})

describe('FolderCache', () => {
  it('serves a folder returned to, but a repeat listing (manual refresh) re-reads', async () => {
    let now = 1000
    const cache = new FolderCache({ ttlMs: 5000, now: () => now })
    let loads = 0
    const loader = async () => [entry(`v${++loads}`)]
    expect((await cache.load('/a', loader))[0]?.name).toBe('v1')
    expect((await cache.load('/b', loader))[0]?.name).toBe('v2')
    expect((await cache.load('/a', loader))[0]?.name).toBe('v1') // Back: cached
    expect((await cache.load('/a', loader))[0]?.name).toBe('v3') // refresh of the folder just listed: fresh
    now += 5001
    await cache.load('/b', loader)
    expect((await cache.load('/a', loader))[0]?.name).toBe('v5') // expired
  })

  it('normalizes keys and hands out copies', async () => {
    const cache = new FolderCache()
    const first = await cache.load('/a//./b/', async () => [entry('x')])
    first[0]!.name = 'mutated'
    await cache.load('/elsewhere', async () => [])
    const again = await cache.load('/a/b', async () => [entry('y')])
    expect(again[0]?.name).toBe('x')
    expect(folderKey('/a/../a')).toBe('/a')
    expect(folderKey('/')).toBe('/')
  })

  it('shares one round trip between concurrent listings', async () => {
    const cache = new FolderCache()
    let loads = 0
    const loader = async () => {
      loads++
      await delay(10)
      return [entry('x')]
    }
    const [one, two] = await Promise.all([cache.load('/a', loader), cache.load('/a', loader)])
    expect(loads).toBe(1)
    expect(one).toEqual(two)
  })

  it('a mutation during a listing keeps the stale result out of the cache', async () => {
    const cache = new FolderCache()
    let release!: () => void
    const slow = cache.load(
      '/a',
      () =>
        new Promise(resolve => {
          release = () => resolve([entry('stale')])
        }),
    )
    cache.invalidateParent('/a/new-file')
    release()
    expect((await slow)[0]?.name).toBe('stale') // the caller that started before the mutation
    await cache.load('/b', async () => [])
    expect((await cache.load('/a', async () => [entry('fresh')]))[0]?.name).toBe('fresh')
  })

  it('a caller arriving after a mutation does not join the stale in-flight listing', async () => {
    const cache = new FolderCache()
    let release!: () => void
    const slow = cache.load(
      '/a',
      () =>
        new Promise(resolve => {
          release = () => resolve([entry('stale')])
        }),
    )
    cache.invalidateParent('/a/created.txt')
    expect((await cache.load('/a', async () => [entry('fresh')]))[0]?.name).toBe('fresh')
    release()
    expect((await slow)[0]?.name).toBe('stale')
  })

  it('invalidateParent drops the holding folder; subtree drops everything below', async () => {
    const cache = new FolderCache()
    let loads = 0
    const loader = async () => [entry(`v${++loads}`)]
    await cache.load('/a', loader)
    await cache.load('/a/sub', loader)
    await cache.load('/other', loader)
    cache.invalidateParent('/a/created.txt')
    expect((await cache.load('/a', loader))[0]?.name).toBe('v4')
    await cache.load('/other', loader) // cached, moves lastPath away
    expect((await cache.load('/a/sub', loader))[0]?.name).toBe('v2') // untouched by the parent drop
    cache.invalidate('/a', true)
    await cache.load('/other', loader)
    expect((await cache.load('/a/sub', loader))[0]?.name).toBe('v5')
    await cache.load('/other', loader)
    cache.invalidateParent('relative.txt') // unknown folder: everything goes
    expect((await cache.load('/a/sub', loader))[0]?.name).toBe('v6')
  })

  it('evicts the least recently used folders past the cap', async () => {
    const cache = new FolderCache({ maxEntries: 2 })
    let loads = 0
    const loader = async () => [entry(`v${++loads}`)]
    await cache.load('/a', loader)
    await cache.load('/b', loader)
    await cache.load('/a', loader) // cached, now most recent
    await cache.load('/c', loader) // evicts /b
    expect((await cache.load('/a', loader))[0]?.name).toBe('v1')
    await cache.load('/c', loader)
    expect((await cache.load('/b', loader))[0]?.name).toBe('v4')
  })
})

describe('enhanceFileAccess', () => {
  const fake = () => {
    const calls: unknown[][] = []
    const target: any = {
      marker: 'session',
      createReadStream: (p: string, options: unknown) => (calls.push(['read', p, options]), new PassThrough()),
      createWriteStream: (p: string, options: unknown) => (calls.push(['write', p, options]), new PassThrough()),
      fastGet: (...args: unknown[]) => (calls.push(['fastGet', ...args.slice(0, 3)]), (args.at(-1) as any)(null)),
      fastPut: (...args: unknown[]) => (calls.push(['fastPut', ...args.slice(0, 3)]), (args.at(-1) as any)(null)),
      mkdir: (p: string, cb: any) => (calls.push(['mkdir', p]), cb(null)),
      rename: (a: string, b: string, cb: any) => (calls.push(['rename', a, b]), cb(null)),
      writeFile: (...args: unknown[]) => (calls.push(['writeFile', args[0]]), (args.at(-1) as any)(null)),
      end: () => calls.push(['end']),
      whoami() {
        return this.marker
      },
    }
    return { target, calls }
  }

  it('injects chunking into streams and fast transfers, forwards the rest bound', async () => {
    const { target, calls } = fake()
    const files: any = enhanceFileAccess(target)
    files.createReadStream('/a', { start: 5 })
    files.createWriteStream('/b')
    await new Promise((resolve, reject) => files.fastGet('/r', '/l', (e: Error) => (e ? reject(e) : resolve(null))))
    await new Promise((resolve, reject) =>
      files.fastPut('/l', '/r', { concurrency: 4 }, (e: Error) => (e ? reject(e) : resolve(null))),
    )
    expect(calls).toEqual([
      ['read', '/a', { start: 5, highWaterMark: SFTP_STREAM_BYTES }],
      ['write', '/b', { highWaterMark: SFTP_STREAM_BYTES }],
      ['fastGet', '/r', '/l', { concurrency: SFTP_FAST_CONCURRENCY, chunkSize: SFTP_CHUNK_BYTES }],
      ['fastPut', '/l', '/r', { concurrency: 4, chunkSize: SFTP_CHUNK_BYTES }],
    ])
    expect(files.whoami()).toBe('session')
    expect(files.symlink).toBeUndefined() // absent stays absent for feature checks
    expect(enhanceFileAccess(files)).toBe(files) // wrapping twice is a no-op
  })

  it('mutations drop the affected listings: create, rename, upload, write stream, end', async () => {
    const { target } = fake()
    const files: any = enhanceFileAccess(target)
    const cache = folderCacheFor(files)
    let loads = 0
    const loader = async () => [entry(`v${++loads}`)]
    const listed = async (folder: string) => (await cache.load(folder, loader))[0]?.name
    const call = (method: string, ...args: unknown[]) =>
      new Promise((resolve, reject) => files[method](...args, (e: Error) => (e ? reject(e) : resolve(null))))

    expect(await listed('/a')).toBe('v1')
    await listed('/b')
    await call('mkdir', '/a/new-dir')
    expect(await listed('/a')).toBe('v3')
    await listed('/b')
    await call('rename', '/a/old', '/c/new')
    expect(await listed('/a')).toBe('v4')
    await listed('/b')
    await call('fastPut', '/local', '/a/uploaded')
    expect(await listed('/a')).toBe('v5')
    await listed('/b')
    const stream = files.createWriteStream('/a/streamed')
    stream.end('data')
    await delay(5)
    expect(await listed('/a')).toBe('v6')
    await listed('/b')
    files.end()
    expect(await listed('/a')).toBe('v7')
  })
})

describe('explorer listing', () => {
  const fakeFiles = (links: number) => {
    let readdirs = 0
    let activeStats = 0
    let peakStats = 0
    const files: any = {
      realpath: (p: string, cb: any) => cb(null, p),
      stat: async (_p: string, cb: any) => {
        peakStats = Math.max(peakStats, ++activeStats)
        await delay(5)
        activeStats--
        cb(null, { isDirectory: () => true })
      },
      readdir: (p: string, cb: any) => {
        readdirs++
        const items = Array.from({ length: links }, (_, i) => ({
          filename: `link${i}`,
          longname: 'lrwxrwxrwx 1 owner group 0 Jan 1 00:00 link',
          attrs: { mode: 0o120777, size: 0, mtime: 0, uid: 1, gid: 2 },
        }))
        items.push({
          filename: '../escape',
          longname: 'lrwxrwxrwx 1 owner group 0 Jan 1 00:00 escape',
          attrs: { mode: 0o120777, size: 0, mtime: 0, uid: 1, gid: 2 },
        })
        cb(null, items)
      },
    }
    return { files, counts: () => ({ readdirs, peakStats }) }
  }

  it('stats symlink targets in parallel, bounded, and caches the listing', async () => {
    const { files, counts } = fakeFiles(64)
    const listing = await listDirectory(files, '/dir', true)
    expect(listing.entries).toHaveLength(65)
    expect(listing.entries[0]).toMatchObject({ isDir: true, isLink: true, owner: 'owner' })
    expect(listing.entries.at(-1)).toMatchObject({ name: '../escape', isDir: false })
    expect(counts().peakStats).toBeLessThanOrEqual(SFTP_META_PARALLEL)
    expect(counts().peakStats).toBeGreaterThan(1)
    await listDirectory(files, '/other', true)
    await listDirectory(files, '/dir', true) // returned to: cached, no second readdir of /dir
    expect(counts().readdirs).toBe(2)
    await listDirectory(files, '/dir', true) // manual refresh: re-read
    expect(counts().readdirs).toBe(3)
  })
})

describe('tree walks', () => {
  const tree = () => {
    const removed: string[] = []
    let active = 0
    let peak = 0
    const dirs: Record<string, string[]> = {
      '/root': ['a', 'b', 'c'],
      '/root/a': ['x', 'y'],
      '/root/b': [],
      '/root/c': ['z'],
    }
    const files: any = {
      lstat: async (p: string, cb: any) => {
        peak = Math.max(peak, ++active)
        await delay(3)
        active--
        cb(null, { mode: p in dirs ? 0o040755 : 0o100644, isDirectory: () => p in dirs })
      },
      readdir: (p: string, cb: any) =>
        cb(
          null,
          (dirs[p] ?? []).map(filename => ({
            filename,
            longname: '',
            attrs: {
              mode: `/root/${filename}` in dirs || p + '/' + filename in dirs ? 0o040755 : 0o100644,
              size: 2,
              mtime: 0,
              uid: 0,
              gid: 0,
            },
          })),
        ),
      unlink: (p: string, cb: any) => (removed.push(p), cb(null)),
      rmdir: (p: string, cb: any) => (removed.push(p), cb(null)),
    }
    return { files, removed, peak: () => peak }
  }

  it('removeTree deletes children before parents, in parallel', async () => {
    const { files, removed } = tree()
    await removeTree(files, '/root')
    expect(new Set(removed)).toEqual(
      new Set(['/root/a/x', '/root/a/y', '/root/a', '/root/b', '/root/c/z', '/root/c', '/root']),
    )
    expect(removed.indexOf('/root/a')).toBeGreaterThan(removed.indexOf('/root/a/x'))
    expect(removed.at(-1)).toBe('/root')
  })

  it('removeTree refuses a listing that tries to escape the tree', async () => {
    const { files, removed } = tree()
    files.readdir = (_p: string, cb: any) =>
      cb(null, [{ filename: '../victim', longname: '', attrs: { mode: 0o100644, size: 1, mtime: 0, uid: 0, gid: 0 } }])
    await expect(removeTree(files, '/root')).rejects.toThrow(/unsafe/)
    expect(removed).toEqual([])
  })

  it('selectionInfo and chmodTree walk in parallel and skip links', async () => {
    const { files } = tree()
    const info = await selectionInfo(files, ['/root'])
    expect(info).toMatchObject({ files: 3, dirs: 3, size: 6, partial: false })
    const chmodded: string[] = []
    files.chmod = (p: string, _mode: number, cb: any) => (chmodded.push(p), cb(null))
    await chmodTree(files, '/root', { mode: '755', scope: 'all', owner: null })
    expect(new Set(chmodded)).toEqual(
      new Set(['/root', '/root/a', '/root/b', '/root/c', '/root/a/x', '/root/a/y', '/root/c/z']),
    )
    expect(chmodded[0]).toBe('/root') // a traversable mode goes first, so an unreadable folder is repaired
  })
})

describe('drag-out downloads', () => {
  it('downloads siblings in parallel within the transfer cap and the size budget', async () => {
    let active = 0
    let peak = 0
    const files: any = {
      stat: (p: string, cb: any) =>
        cb(null, { size: 10, mtime: 1, mode: 0o100644, isDirectory: () => p === '/dir', isSymbolicLink: () => false }),
      lstat: (p: string, cb: any) =>
        cb(null, { size: 10, mtime: 1, mode: 0o100644, isDirectory: () => p === '/dir', isSymbolicLink: () => false }),
      readdir: (_p: string, cb: any) =>
        cb(
          null,
          Array.from({ length: 12 }, (_, i) => ({
            filename: `f${i}`,
            longname: '',
            attrs: { mode: 0o100644, size: 10, mtime: 0, uid: 0, gid: 0 },
          })),
        ),
      createReadStream: () => {
        peak = Math.max(peak, ++active)
        const stream = new PassThrough()
        setTimeout(() => {
          active--
          stream.end('x')
        }, 10)
        return stream
      },
    }
    const ctx: any = {
      connections: { files: () => files, get: () => ({}) },
      t: (key: string) => key,
    }
    const cache = new DragCache(ctx)
    try {
      const [local] = await cache.prepare('conn', ['/dir'])
      expect(fs.readdirSync(local as string)).toHaveLength(12)
      expect(peak).toBeGreaterThan(1)
      expect(peak).toBeLessThanOrEqual(4)
    } finally {
      cache.clear()
    }
  })
})

describe('storage facade chunking', () => {
  it('honours the stream buffer and accepts ssh2 transfer options', async () => {
    const stored = new Map<string, Buffer>()
    const backend: any = {
      stat: async () => ({ size: 5, mtime: 0, dir: false }),
      list: async () => [],
      get: async () => Readable.from(['hello']),
      put: async (p: string, data: Buffer) => void stored.set(p, data),
      putFile: async (p: string, local: string) => void stored.set(p, fs.readFileSync(local)),
      mkdir: async () => {},
      remove: async () => {},
      move: async () => {},
    }
    const facade: any = sftpOver(backend)
    const read = facade.createReadStream('/a.txt', { highWaterMark: SFTP_STREAM_BYTES })
    expect(read.readableHighWaterMark).toBe(SFTP_STREAM_BYTES)
    const chunks: Buffer[] = []
    for await (const chunk of read) chunks.push(chunk as Buffer)
    expect(Buffer.concat(chunks).toString()).toBe('hello')

    const write = facade.createWriteStream('/b.txt', { highWaterMark: SFTP_STREAM_BYTES }) as Writable
    expect(write.writableHighWaterMark).toBe(SFTP_STREAM_BYTES)
    await new Promise<void>((resolve, reject) => write.end('staged', (e?: Error) => (e ? reject(e) : resolve())))
    expect(stored.get('/b.txt')?.toString()).toBe('staged')

    const tmp = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'cd-sftp-')), 'out.txt')
    await new Promise<void>((resolve, reject) =>
      facade.fastGet('/a.txt', tmp, { concurrency: 32, chunkSize: SFTP_CHUNK_BYTES }, (e: Error) =>
        e ? reject(e) : resolve(),
      ),
    )
    expect(fs.readFileSync(tmp, 'utf8')).toBe('hello')
    await new Promise<void>((resolve, reject) =>
      facade.fastPut(tmp, '/c.txt', { concurrency: 32, chunkSize: SFTP_CHUNK_BYTES }, (e: Error) =>
        e ? reject(e) : resolve(),
      ),
    )
    expect(stored.get('/c.txt')?.toString()).toBe('hello')
  })
})

describe('review fixes', () => {
  it('chmodTree repairs an unreadable folder, and a locking mode still goes last', async () => {
    let readable = false
    const order: string[] = []
    const files: any = {
      readdir: (p: string, cb: any) => {
        if (p === '/root' && !readable) return cb(new Error('Permission denied'))
        cb(
          null,
          p === '/root'
            ? [{ filename: 'f', longname: '', attrs: { mode: 0o100644, size: 1, mtime: 0, uid: 0, gid: 0 } }]
            : [],
        )
      },
      chmod: (p: string, mode: number, cb: any) => {
        order.push(`${p}:${mode.toString(8)}`)
        if (p === '/root' && mode === 0o755) readable = true
        cb(null)
      },
    }
    await chmodTree(files, '/root', { mode: '755', scope: 'all', owner: null })
    expect(order).toEqual(['/root:755', '/root/f:755'])
    order.length = 0
    await chmodTree(files, '/root', { mode: '000', scope: 'all', owner: null })
    expect(order).toEqual(['/root/f:0', '/root:0'])
  })

  it('handle-based writes drop the listing on write and close; a disabled cache never serves', async () => {
    const handle = Buffer.from('h')
    const target: any = {
      open: (_p: string, _mode: string, cb: any) => cb(null, handle),
      write: (_h: unknown, _b: unknown, _o: number, _l: number, _pos: number, cb: any) => cb(null),
      close: (_h: unknown, cb: any) => cb(null),
    }
    const files: any = enhanceFileAccess(target)
    const cache = folderCacheFor(files)
    let loads = 0
    const loader = async () => [entry(`v${++loads}`)]
    const listed = async (folder: string) => (await cache.load(folder, loader))[0]?.name
    const call = (method: string, ...args: unknown[]) =>
      new Promise((resolve, reject) => files[method](...args, (e: Error, v: unknown) => (e ? reject(e) : resolve(v))))
    expect(await listed('/a')).toBe('v1')
    await listed('/b')
    const opened = await call('open', '/a/file', 'w')
    expect(await listed('/a')).toBe('v3')
    await listed('/b')
    await call('write', opened, Buffer.from('x'), 0, 1, 0)
    expect(await listed('/a')).toBe('v4')
    await listed('/b')
    await call('close', opened)
    expect(await listed('/a')).toBe('v5')

    const local: any = enhanceFileAccess({ ...target }, { folderCache: false })
    const localCache = folderCacheFor(local)
    expect((await localCache.load('/a', loader))[0]?.name).toBe('v6')
    await localCache.load('/b', loader)
    expect((await localCache.load('/a', loader))[0]?.name).toBe('v8')
  })

  it('drag-out stops at a symlink cycle instead of recursing forever', async () => {
    const files: any = {
      stat: (_p: string, cb: any) => cb(null, { size: 0, mtime: 1, isDirectory: () => true }),
      lstat: (_p: string, cb: any) =>
        cb(null, { size: 0, mtime: 1, isDirectory: () => true, isSymbolicLink: () => false }),
      readdir: (_p: string, cb: any) =>
        cb(null, [{ filename: 'loop', longname: '', attrs: { mode: 0o040755, size: 0, mtime: 0, uid: 0, gid: 0 } }]),
      fastGet: (_r: string, _l: string, cb: any) => cb(null),
    }
    const ctx: any = { connections: { files: () => files, get: () => ({}) }, t: (key: string) => key }
    const cache = new DragCache(ctx)
    try {
      await expect(cache.prepare('conn', ['/dir'])).rejects.toThrow(/too deep/)
    } finally {
      cache.clear()
    }
  })
})
