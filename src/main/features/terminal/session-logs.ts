// Terminal logs: what an SSH terminal displays is written, as plain text (log-text.ts), to a file of this computer,
// one file per terminal session (<folder>/<server>_<date>_<time>.log, readable by this user only).
import fs from 'node:fs'
import path from 'node:path'
import { LogText } from './log-text'

export const LOG_RETENTION = { maxAgeMs: 30 * 24 * 60 * 60 * 1000, maxFiles: 200, maxBytes: 100 * 1024 * 1024 }

interface OpenLog {
  file: string
  out: fs.WriteStream
  text: LogText
}

const pad = (n: number) => String(n).padStart(2, '0')

/** 2026-12-07_14-32-05 in the time of this computer */
export function stamp(date: Date): string {
  const day = `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`
  return `${day}_${pad(date.getHours())}-${pad(date.getMinutes())}-${pad(date.getSeconds())}`
}

/** a server name as part of a file name */
export const fileLabel = (name: string): string =>
  name
    .normalize('NFKD')
    .replace(/[^\w.-]+/g, '-')
    .replace(/^[-.]+|-+$/g, '')
    .slice(0, 60) || 'server'

export class TerminalLogs {
  private readonly open = new Map<string, OpenLog>()

  constructor(
    /** the folder of the logs (it may change in the settings) */
    private readonly root: () => string,
    private readonly now: () => Date = () => new Date(),
  ) {
    this.prune() // retention also at startup, not only when a new session starts
  }

  /** the log of a terminal session, if it is written */
  fileOf(id: string): string | null {
    return this.open.get(id)?.file ?? null
  }

  /** starts writing the log of a terminal session (nothing changes when it already is); -> its file */
  start(id: string, server: { name?: string; host: string; user?: string }): string {
    const current = this.open.get(id)
    if (current) return current.file
    fs.mkdirSync(this.root(), { recursive: true, mode: 0o700 })
    // resolve a user-chosen symlinked folder, then tighten the real folder
    // before any plaintext log lands there
    const dir = fs.realpathSync(this.root())
    const stat = fs.statSync(dir)
    if (!stat.isDirectory()) throw new Error('terminal log folder is not a directory')
    if (process.platform !== 'win32' && (stat.mode & 0o077) !== 0) {
      try {
        fs.chmodSync(dir, 0o700)
      } catch {
        throw new Error('terminal log folder cannot be made private (chmod 700 failed)')
      }
    }
    const date = this.now()
    const base = `${fileLabel(server.name || server.host)}_${stamp(date)}`
    let file = path.join(dir, `${base}.log`)
    for (let n = 2; fs.existsSync(file); n++) file = path.join(dir, `${base}-${n}.log`)
    const target = server.user ? `${server.user}@${server.host}` : server.host
    fs.writeFileSync(file, `# Cyber Mouse · ${target} · ${date.toLocaleString()}\n\n`, { mode: 0o600, flag: 'wx' })
    const out = fs.createWriteStream(file, { flags: 'a' })
    out.on('error', error => {
      console.error('Terminal log:', error.message)
      this.open.delete(id)
    })
    this.open.set(id, { file, out, text: new LogText() })
    this.prune(dir) // after registering, so the new log counts toward the caps
    return file
  }

  /** deletes old terminal logs in the folder: past the age, count or total-size cap, oldest first;
   * logs being written and non-regular files (symlinks included) are never touched */
  prune(dir?: string): void {
    let names: string[]
    try {
      dir ??= this.root()
      names = fs.readdirSync(dir)
    } catch {
      return
    }
    const openFiles = new Set(
      [...this.open.values()]
        .map(log => log.file)
        .filter(file => path.dirname(path.resolve(file)) === path.resolve(dir)),
    )
    const files = names
      .filter(name => /_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(-\d+)?\.log$/.test(name))
      .flatMap(name => {
        const file = path.join(dir, name)
        try {
          const st = fs.lstatSync(file)
          return st.isFile() && !openFiles.has(file) ? [{ file, mtime: st.mtimeMs, size: st.size }] : []
        } catch {
          return []
        }
      })
      .sort((a, b) => b.mtime - a.mtime)
    const cutoff = this.now().getTime() - LOG_RETENTION.maxAgeMs
    // open logs count toward the caps but are never deleted
    let kept = openFiles.size
    let bytes = 0
    for (const file of openFiles) {
      try {
        bytes += fs.lstatSync(file).size
      } catch {
        /* gone */
      }
    }
    for (const f of files) {
      kept++
      bytes += f.size
      if (f.mtime < cutoff || kept > LOG_RETENTION.maxFiles || bytes > LOG_RETENTION.maxBytes) {
        try {
          fs.unlinkSync(f.file)
        } catch {
          /* already gone */
        }
      }
    }
  }

  /** what the terminal displayed */
  write(id: string, data: string): void {
    const log = this.open.get(id)
    if (!log) return
    const lines = log.text.push(data)
    if (lines) log.out.write(lines)
  }

  /** the terminal session ended: its last line is written and the file closed */
  stop(id: string): void {
    const log = this.open.get(id)
    if (!log) return
    this.open.delete(id)
    const rest = log.text.end()
    log.out.end(rest || undefined)
  }

  stopAll(): void {
    for (const id of [...this.open.keys()]) this.stop(id)
  }
}
