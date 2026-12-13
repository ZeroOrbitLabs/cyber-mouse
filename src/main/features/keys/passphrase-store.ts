// Fork addition: opt-in persistence of key passphrases, encrypted with the OS keychain
// (Electron safeStorage via core/secrets), in a mode-600 file in userData. Refuses to
// store when the keychain is unavailable, like every other secret in Cyber Mouse.
//
// All passphrases live in ONE encrypted blob (format v2), so loading them is a
// single keychain read per launch instead of one prompt per remembered key on
// macOS builds whose ad-hoc signature cannot persist "Always Allow".
// The legacy per-entry format is read once and migrated to v2.
import fs from 'node:fs'
import path from 'node:path'
import { decryptOrEmpty, encryptSecret, keychainAvailable } from '../../core/secrets'

export interface PassphraseStore {
  /** every stored passphrase, decrypted, by key id (key file path or 'cloud:<server id>') */
  load(): Map<string, string>
  save(keyId: string, passphrase: string): void
  forget(keyId: string): void
  forgetAll(): void
}

// legacy format: one encrypted value per key id
function loadLegacy(raw: Record<string, unknown>, write: (values: Map<string, string>) => void): Map<string, string> {
  const loaded = new Map<string, string>()
  let unreadable = 0
  for (const [keyId, encrypted] of Object.entries(raw)) {
    if (typeof encrypted !== 'string') continue
    const passphrase = decryptOrEmpty(encrypted)
    if (passphrase) loaded.set(keyId, passphrase)
    else unreadable++
  }
  // migrate to the single-blob format, but only when every entry read
  // back: migrating a partial read would destroy the unreadable entries
  if (keychainAvailable() && Object.keys(raw).length > 0 && unreadable === 0) {
    try {
      write(loaded)
    } catch {
      // read-only userData: the in-memory map is still correct
    }
  }
  return loaded
}

export function createPassphraseStore(file: string): PassphraseStore {
  const readRaw = (): Record<string, unknown> => {
    try {
      const parsed: unknown = JSON.parse(fs.readFileSync(file, 'utf8'))
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {}
      return parsed as Record<string, unknown>
    } catch {
      return {}
    }
  }
  const write = (values: Map<string, string>): void => {
    // encryptSecret throws when the keychain is unavailable: nothing is stored in clear
    const blob = encryptSecret(JSON.stringify(Object.fromEntries(values)), 'keychain_unavailable')
    fs.mkdirSync(path.dirname(file), { recursive: true })
    const temp = file + '.tmp'
    fs.rmSync(temp, { force: true })
    fs.writeFileSync(temp, JSON.stringify({ v: 2, blob }, null, 2), { mode: 0o600 })
    fs.renameSync(temp, file)
    fs.chmodSync(file, 0o600)
  }
  // null when a stored blob exists but cannot be decrypted right now (e.g.
  // the Keychain prompt was denied): callers must not overwrite it then,
  // or every remembered passphrase would be cleared by one failed read
  const loadOrNull = (): Map<string, string> | null => {
    const raw = readRaw()
    if (raw.v === 2 && typeof raw.blob === 'string') {
      try {
        const parsed: unknown = JSON.parse(decryptOrEmpty(raw.blob))
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null
        return new Map(
          Object.entries(parsed).filter((entry): entry is [string, string] => typeof entry[1] === 'string'),
        )
      } catch {
        return null
      }
    }
    return loadLegacy(raw, write)
  }
  const load = (): Map<string, string> => loadOrNull() ?? new Map()
  return {
    load,
    save(keyId, passphrase) {
      const values = loadOrNull()
      if (!values) throw new Error('keychain_unavailable')
      values.set(keyId, passphrase)
      write(values)
    },
    forget(keyId) {
      const values = loadOrNull()
      if (!values || !values.delete(keyId)) return
      write(values)
    },
    forgetAll() {
      fs.rmSync(file, { force: true })
      fs.rmSync(file + '.tmp', { force: true })
    },
  }
}
