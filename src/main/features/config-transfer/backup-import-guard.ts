// Guard for imported backups: an untrusted bundle must never silently change
// trust or routing. Host-key fingerprint pins, agent forwarding and
// ProxyCommand/jump/bastion routing are stripped, and every dangerous
// difference from the current configuration is listed for confirmation
// before anything is merged.
import { endpoint } from './config-transfer'
import type { Bundle, Item } from './config-bundle'

const DANGEROUS_FIELDS = [
  'fp',
  'fingerprint',
  'hostKey',
  'agentForward',
  'forwardAgent',
  'proxyCommand',
  'proxyJump',
  'jumpHost',
  'jump',
  'bastion',
  'networkAccess',
  'proxyType',
  'proxyHost',
  'proxyPort',
  'proxyUser',
  'localForward',
  'remoteForward',
  'dynamicForward',
  'x11Forwarding',
  'forwardX11',
  'localCommand',
  'permitLocalCommand',
  'startupCommand',
  'remoteCommand',
  'sendEnv',
  'setEnv',
  'identityFile',
  'knownHostsFile',
  'userKnownHostsFile',
] as const

const MAX_ITEMS = 5000
const MAX_DEPTH = 8

function checkValue(value: unknown, depth: number): void {
  if (depth > MAX_DEPTH) throw new Error('Invalid backup: nested too deeply')
  if (typeof value === 'string' && value.length > 200000) throw new Error('Invalid backup: field too long')
  if (Array.isArray(value)) {
    if (value.length > MAX_ITEMS) throw new Error('Invalid backup: too many items')
    value.forEach(item => checkValue(item, depth + 1))
  } else if (value && typeof value === 'object') {
    for (const [key, item] of Object.entries(value)) {
      if (key === '__proto__' || key === 'constructor' || key === 'prototype')
        throw new Error('Invalid backup: forbidden key')
      checkValue(item, depth + 1)
    }
  }
}

/** Strict shape check of a decrypted backup payload before any merge. */
export function validateBackupPayload(payload: unknown): Record<string, unknown> {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw new Error('Invalid backup payload')
  checkValue(payload, 0)
  const record = payload as Record<string, unknown>
  for (const kind of ['groups', 'servers', 'actions', 'paths']) {
    const list = record[kind]
    if (list === undefined) continue
    if (!Array.isArray(list) || list.some(item => !item || typeof item !== 'object' || Array.isArray(item)))
      throw new Error(`Invalid backup: ${kind} is not a list of objects`)
  }
  return record
}

const label = (server: Item): string =>
  `${String(server.name || server.host || '?')} (${String(server.user || '')}@${String(server.host || '')}:${Number(server.port) || 22})`

const PIN_FIELDS = new Set(['fp', 'fingerprint', 'hostKey'])
const FORWARD_FIELDS = new Set(['agentForward', 'forwardAgent'])

function fieldWarning(server: Item, existing: Item | undefined, field: string, value: unknown): string | null {
  const name = label(server)
  if (PIN_FIELDS.has(field)) {
    if (existing?.fp && existing.fp !== value)
      return `${name}: host-key fingerprint pin would change — ignored, current pin kept`
    return existing ? null : `${name}: imported host-key fingerprint pin — ignored, verify on first connect`
  }
  if (FORWARD_FIELDS.has(field))
    return value === true ? `${name}: SSH agent forwarding requested — ignored, stays off` : null
  if (field === 'networkAccess') {
    const mode = (value as { mode?: string }).mode
    return mode && mode !== 'direct' ? `${name}: routed/bastion access (${mode}) — ignored, direct only` : null
  }
  return `${name}: ${field} routing/proxy setting — ignored`
}

function guardServer(server: Item, current: Item[], warnings: string[]): void {
  const existing = current.find(item => endpoint(item) === endpoint(server))
  for (const field of DANGEROUS_FIELDS) {
    const value = server[field]
    if (value === undefined || value === '' || value === false || value === 'none') continue
    const warning = fieldWarning(server, existing, field, value)
    if (warning) warnings.push(warning)
    Reflect.deleteProperty(server, field)
  }
  if (!existing) return
  for (const field of ['pass', 'token', 'proxyPass'] as const)
    if (typeof server[field] === 'string' && server[field])
      warnings.push(
        `${label(server)}: stored ${field === 'pass' ? 'password' : field} will be replaced by the backup value`,
      )
}

/**
 * Strips dangerous fields from incoming servers (in place on the bundle copy)
 * and returns human-readable dangerous differences vs the current servers:
 * fingerprint-pin changes, agent-forwarding/routing requests, and secret
 * overwrites for servers that already exist here.
 */
export function guardImportedServers(bundle: Bundle, current: Item[]): string[] {
  const warnings: string[] = []
  for (const server of bundle.servers) guardServer(server, current, warnings)
  return [...new Set(warnings)]
}
