// Atomic, durable file writes: temp file in the same folder + fsync + rename
// + directory fsync. A crash or power loss leaves either the old file or the
// new one, never a torn write. Every configuration/secret store writes here.
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'

export function fsyncDirectory(dir: string): void {
  try {
    const fd = fs.openSync(dir, 'r')
    try {
      fs.fsyncSync(fd)
    } finally {
      fs.closeSync(fd)
    }
  } catch {
    /* directory fsync unsupported on this platform; the file itself is fsynced */
  }
}

/** Writes `data` to `file` atomically with the given mode (default 0600). */
export function writeFileAtomicSync(file: string, data: string | Buffer, mode = 0o600): void {
  const dir = path.dirname(file)
  fs.mkdirSync(dir, { recursive: true })
  const temp = path.join(dir, `.${path.basename(file)}.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`)
  try {
    const fd = fs.openSync(temp, 'wx', mode)
    try {
      fs.writeFileSync(fd, data)
      fs.fchmodSync(fd, mode)
      fs.fsyncSync(fd)
    } finally {
      fs.closeSync(fd)
    }
  } catch (error) {
    fs.rmSync(temp, { force: true })
    throw error
  }
  try {
    // rename replaces the destination itself, never a symlink target
    fs.renameSync(temp, file)
  } catch (error) {
    fs.rmSync(temp, { force: true })
    throw error
  }
  fsyncDirectory(dir)
}

/**
 * Moves a corrupt/unreadable file aside (never deletes it) and returns the
 * quarantine path. The original bytes stay available for manual recovery.
 */
export function quarantineFile(file: string): string {
  const stamp = new Date().toISOString().replace(/[:.]/g, '-')
  let target = `${file}.corrupt-${stamp}`
  for (let i = 2; fs.existsSync(target); i++) target = `${file}.corrupt-${stamp}-${i}`
  fs.renameSync(file, target)
  try {
    fs.chmodSync(target, 0o600)
  } catch {
    /* best-effort */
  }
  fsyncDirectory(path.dirname(file))
  return target
}

/** Tightens a file's mode when a restore/copy widened it. */
export function tightenMode(file: string, mode = 0o600): void {
  try {
    if (fs.statSync(file).mode & 0o777 & ~mode) fs.chmodSync(file, mode)
  } catch {
    /* best-effort; the caller decides whether the file is usable */
  }
}

/** Ensures a directory exists with mode 0700, tightening an existing wider one. */
export function ensurePrivateDir(dir: string): void {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  try {
    if (fs.statSync(dir).mode & 0o077) fs.chmodSync(dir, 0o700)
  } catch {
    /* best-effort */
  }
}
