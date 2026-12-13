// Local audit log: security-relevant events (backup export/import, host-key
// trust decisions) appended as JSON lines in userData, mode 600. If the Mac
// is compromised this is evidence of what the app did, not a prevention:
// server-side limits/logging (docs/server-hardening.md) are the real bound.
import fs from 'node:fs'
import path from 'node:path'

let auditFile: string | undefined

export function initAuditLog(userData: string): void {
  auditFile = path.join(userData, 'audit.log')
}

export function audit(event: string, detail: Record<string, unknown> = {}): void {
  if (!auditFile) return
  try {
    const line = JSON.stringify({ at: new Date().toISOString(), event, ...detail }) + '\n'
    fs.appendFileSync(auditFile, line, { mode: 0o600 })
    fs.chmodSync(auditFile, 0o600)
  } catch {
    // auditing must never break the action it records
  }
}
