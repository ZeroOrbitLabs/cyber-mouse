// A side is one end of a copy: the local disk (OS paths) or an SFTP-like session (SFTP or the local pane).
// canRead / canWrite tell whether a transfer can continue in the middle of a file on that end.
import fs from 'node:fs'
import path from 'node:path'
import type { Readable, Writable } from 'node:stream'
import type { FileAccess } from '../../core/connections'
import { call } from '../../core/shell'

const posix = path.posix

export interface SideInfo {
  isDirectory: boolean
  isLink?: boolean
  size: number
  /** ms */
  mtime: number
  /** permission bits (0o7777) when the side reports them */
  mode?: number
}

/** A source mode safe to apply at the target: setuid/setgid/sticky never travel. */
export const safeMode = (mode: number | undefined): number | undefined =>
  mode === undefined ? undefined : mode & 0o777

/** Restrictive creation mode: owner-only until the copy finishes and the real mode is applied. */
export const creationMode = (mode: number | undefined): number | undefined =>
  mode === undefined ? undefined : 0o600 | (mode & 0o100)

/** an entry of a folder with its size and date (synchronization) */
export interface SideEntry {
  name: string
  isLink: boolean
  isDirectory?: boolean
  size?: number
  mtime?: number
  mode?: number
}

export interface Side {
  join(...parts: string[]): string
  name(p: string): string
  parent(p: string): string
  canRead: boolean
  canWrite: boolean
  stat(p: string): Promise<SideInfo>
  /** like stat, but a symbolic link is reported as a link */
  lstat(p: string): Promise<SideInfo>
  /** null when nothing is there */
  info(p: string): Promise<SideInfo | null>
  /** null when nothing is there; a broken link still counts */
  linfo(p: string): Promise<SideInfo | null>
  real(p: string): Promise<string>
  list(p: string): Promise<string[]>
  mkdir(p: string, mode?: number): Promise<unknown>
  size(p: string): Promise<number | null>
  read(p: string, start?: number): Readable
  write(p: string, start?: number, mode?: number): Writable
  /** applies permission bits; absent when the side cannot */
  chmod?(p: string, mode: number): Promise<unknown>
  entries(p: string): Promise<SideEntry[]>
  remove(p: string): Promise<unknown>
  /** carries a date over (the local disk, SFTP) */
  setTime?(p: string, ms: number): Promise<unknown>
}

/** SFTP gives seconds, fs a Date */
const msOf = (t: unknown): number => (typeof t === 'number' ? t * 1000 : Number(t) || 0)

/** Windows reports synthetic modes (0666); they must not travel to a server. */
const diskMode = (st: fs.Stats): number | undefined => (process.platform === 'win32' ? undefined : st.mode & 0o7777)

async function diskEntry(dir: string, entry: fs.Dirent): Promise<SideEntry> {
  const st = await fs.promises.stat(path.join(dir, entry.name)).catch(() => null)
  if (!st) return { name: entry.name, isLink: true }
  const isDirectory = st.isDirectory()
  // a link is followed to a file, never to a folder
  return {
    ...{ name: entry.name, isLink: entry.isSymbolicLink() && isDirectory, isDirectory },
    ...{ size: isDirectory ? 0 : st.size, mtime: st.mtimeMs, mode: diskMode(st) },
  }
}

export const diskSide: Side = {
  join: path.join,
  name: path.basename,
  parent: path.dirname,
  canRead: true,
  canWrite: true,
  stat: async p => {
    const st = await fs.promises.stat(p)
    return { isDirectory: st.isDirectory(), isLink: false, size: st.size, mtime: st.mtimeMs, mode: diskMode(st) }
  },
  lstat: async p => {
    const st = await fs.promises.lstat(p)
    return {
      isDirectory: st.isDirectory(),
      isLink: st.isSymbolicLink(),
      size: st.size,
      mtime: st.mtimeMs,
      mode: diskMode(st),
    }
  },
  info: p => diskSide.stat(p).catch(() => null),
  linfo: p => diskSide.lstat(p).catch(() => null),
  real: p => fs.promises.realpath(p),
  list: p => fs.promises.readdir(p),
  mkdir: async (p, mode) => {
    if (mode === undefined) return fs.promises.mkdir(p, { recursive: true })
    await fs.promises.mkdir(path.dirname(p), { recursive: true })
    return fs.promises.mkdir(p, { mode }).catch((error: NodeJS.ErrnoException) => {
      if (error.code !== 'EEXIST') throw error
    })
  },
  size: p =>
    fs.promises.stat(p).then(
      st => st.size,
      () => null,
    ),
  read: (p, start) => fs.createReadStream(p, start ? { start } : {}),
  write: (p, start, mode) => fs.createWriteStream(p, start ? { flags: 'r+', start, mode } : { mode }),
  chmod: (p, mode) => fs.promises.chmod(p, mode),
  entries: async p => Promise.all((await fs.promises.readdir(p, { withFileTypes: true })).map(d => diskEntry(p, d))),
  remove: p => fs.promises.rm(p, { recursive: true, force: true }),
  setTime: (p, ms) => fs.promises.utimes(p, ms / 1000, ms / 1000),
}

interface RemoteStats {
  isDirectory(): boolean
  isSymbolicLink?(): boolean
  size: number
  mtime: unknown
  mode?: number
  modeKnown?: boolean
}

interface RemoteEntry {
  filename: string
  attrs: Partial<RemoteStats>
}

type Session = Omit<FileAccess, 'createReadStream'> & {
  canResume?: { read?: boolean; write?: boolean }
  createReadStream(path: string, options?: object): Readable
  createWriteStream?(path: string, options?: object): Writable
}

const realEntries = (list: RemoteEntry[]) => list.filter(e => e.filename !== '.' && e.filename !== '..')

function assertPlainEntryName(name: string): void {
  if (!name || name === '.' || name === '..' || /[/\\\0]/.test(name))
    throw new Error('unsafe entry name in folder listing')
}

/** an SFTP-like session as a side */
export class SftpSide implements Side {
  readonly join = posix.join
  readonly name = posix.basename
  readonly parent = posix.dirname
  readonly canRead: boolean
  readonly canWrite: boolean
  /** keeps the local date on the server, so that the next comparison sees the file as unchanged (SFTP only) */
  readonly setTime?: (p: string, ms: number) => Promise<unknown>
  readonly chmod?: (p: string, mode: number) => Promise<unknown>

  constructor(private readonly s: Session) {
    this.canRead = s.canResume?.read ?? true
    this.canWrite = s.canResume?.write ?? true
    if (typeof s.utimes === 'function')
      this.setTime = (p, ms) => this.call('utimes', p, Math.floor(ms / 1000), Math.floor(ms / 1000))
    if (typeof s.chmod === 'function') this.chmod = (p, mode) => this.call('chmod', p, mode)
  }

  private call<T>(method: string, ...args: unknown[]): Promise<T> {
    return call<T>(this.s, method, ...args)
  }

  async stat(p: string): Promise<SideInfo> {
    const st = await this.call<RemoteStats>('stat', p)
    return {
      isDirectory: st.isDirectory(),
      isLink: !!st.isSymbolicLink?.(),
      size: st.size,
      mtime: msOf(st.mtime),
      mode: st.mode === undefined || st.modeKnown === false ? undefined : st.mode & 0o7777,
    }
  }

  async lstat(p: string): Promise<SideInfo> {
    if (typeof this.s.lstat !== 'function') return this.stat(p)
    const st = await this.call<RemoteStats>('lstat', p)
    return {
      isDirectory: st.isDirectory(),
      isLink: !!st.isSymbolicLink?.(),
      size: st.size,
      mtime: msOf(st.mtime),
      mode: st.mode === undefined || st.modeKnown === false ? undefined : st.mode & 0o7777,
    }
  }

  info(p: string): Promise<SideInfo | null> {
    return this.stat(p).catch(() => null)
  }

  linfo(p: string): Promise<SideInfo | null> {
    return this.lstat(p).catch(() => null)
  }

  real(p: string): Promise<string> {
    return this.call('realpath', p)
  }

  async list(p: string): Promise<string[]> {
    return realEntries(await this.call<RemoteEntry[]>('readdir', p)).map(e => e.filename)
  }

  /** already there is fine; a missing parent is created first */
  async mkdir(p: string, mode?: number): Promise<void> {
    const make = (): Promise<unknown> => (mode === undefined ? this.call('mkdir', p) : this.call('mkdir', p, { mode }))
    try {
      await make()
    } catch (error) {
      const st = await this.call<RemoteStats>('stat', p).catch(() => null)
      if (st?.isDirectory()) return
      const parent = posix.dirname(p)
      if (st || parent === p || (await this.info(parent))) throw error
      await this.mkdir(parent) // ancestors keep default permissions; only the leaf is restricted
      await make()
    }
  }

  size(p: string): Promise<number | null> {
    return this.call<RemoteStats>('stat', p).then(
      st => st.size,
      () => null,
    )
  }

  read(p: string, start?: number): Readable {
    return this.s.createReadStream(p, start ? { start } : {})
  }

  write(p: string, start?: number, mode?: number): Writable {
    if (!this.s.createWriteStream) throw new Error('Cannot write here')
    return this.s.createWriteStream(p, start ? { flags: 'r+', start, mode } : { mode })
  }

  async entries(p: string): Promise<SideEntry[]> {
    return realEntries(await this.call<RemoteEntry[]>('readdir', p)).map(e => ({
      ...{ name: e.filename, isLink: !!e.attrs.isSymbolicLink?.(), isDirectory: !!e.attrs.isDirectory?.() },
      ...{
        size: e.attrs.size || 0,
        mtime: msOf(e.attrs.mtime),
        mode: e.attrs.modeKnown === false ? undefined : e.attrs.mode,
      },
    }))
  }

  /** a file, or a folder and everything in it; nothing there is fine.
   * Entry names from the server are validated, and depth/total are capped. */
  async remove(p: string, depth = 0, budget: { left: number } = { left: 200000 }): Promise<void> {
    if (depth > 64) throw new Error('Folder nesting too deep to delete: ' + p)
    const st = await this.call<RemoteStats>('lstat', p).catch(() => null)
    if (!st) return
    if (!st.isDirectory() || st.isSymbolicLink?.()) return void (await this.call('unlink', p))
    const entries = realEntries(await this.call<RemoteEntry[]>('readdir', p))
    budget.left -= entries.length
    if (budget.left < 0) throw new Error('Too many entries to delete: ' + p)
    for (const e of entries) {
      assertPlainEntryName(e.filename)
      await this.remove(posix.join(p, e.filename), depth + 1, budget)
    }
    await this.call('rmdir', p)
  }
}

export const sftpSide = (s: FileAccess): Side => new SftpSide(s as unknown as Session)
