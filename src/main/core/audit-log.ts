// Local audit log: security-relevant events (backup export/import, host-key
// trust decisions, app unlock) appended as JSON lines in userData, mode 600,
// rotated at 1 MiB (one previous generation kept). A pre-planted symlink is
// never followed: it is replaced by a regular file. If the Mac is
// compromised this is evidence of what the app did, not a prevention.
import fs from 'node:fs'
import path from 'node:path'
import { fsyncDirectory } from './atomic-file'

export const AUDIT_MAX_BYTES = 1024 * 1024

let auditFile: string | undefined
let auditMaxBytes = AUDIT_MAX_BYTES

export function initAuditLog(userData: string, maxBytes = AUDIT_MAX_BYTES): void {
  auditFile = path.join(userData, 'audit.log')
  auditMaxBytes = maxBytes
}

function rotateIfNeeded(file: string): void {
  let stat: fs.Stats
  try {
    stat = fs.lstatSync(file)
  } catch {
    return
  }
  if (stat.isSymbolicLink()) {
    fs.rmSync(file)
    return
  }
  if (!stat.isFile()) throw new Error('audit log is not a regular file')
  if (stat.size < auditMaxBytes) return
  const previous = file + '.1'
  try {
    if (fs.lstatSync(previous).isSymbolicLink()) fs.rmSync(previous)
  } catch {
    /* no previous generation */
  }
  fs.renameSync(file, previous)
  fs.chmodSync(previous, 0o600)
  fsyncDirectory(path.dirname(file))
}

export function audit(event: string, detail: Record<string, unknown> = {}): void {
  if (!auditFile) return
  try {
    rotateIfNeeded(auditFile)
    const line = JSON.stringify({ at: new Date().toISOString(), event, ...detail }) + '\n'
    const fd = fs.openSync(auditFile, 'a', 0o600)
    try {
      fs.fchmodSync(fd, 0o600)
      fs.writeFileSync(fd, line)
      fs.fsyncSync(fd)
    } finally {
      fs.closeSync(fd)
    }
  } catch {
    // auditing must never break the action it records
  }
}
