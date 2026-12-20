// Fork addition: permanent persistence of key passphrases, encrypted with the OS
// keychain (Electron safeStorage via core/secrets), in a mode-600 file in userData.
// Refuses to store when the keychain is unavailable, like every other secret in
// Cyber Mouse. Closing the app, logging out, restarting macOS, or updating the app
// must never delete a remembered passphrase; only keys:forget-passphrases does.
//
// All passphrases live in ONE encrypted blob (format v2, generation-stamped), so loading them is a
// single keychain read per launch instead of one prompt per remembered key on
// macOS builds whose ad-hoc signature cannot persist "Always Allow".
// The legacy per-entry format is read once and migrated to v2.
import fs from 'node:fs'
import path from 'node:path'
import { decryptOrEmpty, encryptSecret, isLegacySecret, keychainAvailable } from '../../core/secrets'

export interface PassphraseStore {
  /** every stored passphrase, decrypted, by key id (key file path or 'cloud:<server id>') */
  load(): Map<string, string>
  save(keyId: string, passphrase: string): void
  forget(keyId: string): void
  forgetAll(): void
}

function parseValues(value: unknown): Map<string, string> | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null
  const entries = Object.entries(value)
  if (!entries.every((entry): entry is [string, string] => typeof entry[1] === 'string')) return null
  return new Map(entries)
}

interface LoadedStore {
  values: Map<string, string>
  generation: number
  forgotten?: boolean
}

function readRaw(target: string): Record<string, unknown> | null | undefined {
  try {
    const parsed: unknown = JSON.parse(fs.readFileSync(target, 'utf8'))
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null
    return parsed as Record<string, unknown>
  } catch (error) {
    // A missing file is a legitimate empty store. A corrupt/unreadable file
    // is not: returning {} there would let the next save erase passphrases.
    return (error as NodeJS.ErrnoException).code === 'ENOENT' ? undefined : null
  }
}

function fsyncDirectory(dir: string): void {
  try {
    const fd = fs.openSync(dir, 'r')
    try {
      fs.fsyncSync(fd)
    } finally {
      fs.closeSync(fd)
    }
  } catch {
    // Some filesystems/platforms do not allow directory fsync.
  }
}

function writeAtomic(target: string, contents: string): void {
  const dir = path.dirname(target)
  fs.mkdirSync(dir, { recursive: true })
  const temp = target + '.tmp'
  fs.rmSync(temp, { force: true })
  const fd = fs.openSync(temp, 'w', 0o600)
  try {
    fs.writeFileSync(fd, contents)
    fs.fsyncSync(fd)
  } finally {
    fs.closeSync(fd)
  }
  fs.renameSync(temp, target)
  fs.chmodSync(target, 0o600)
  fsyncDirectory(dir)
}

function loadV2(raw: Record<string, unknown>): LoadedStore | null {
  if (raw.forgotten === true)
    return {
      values: new Map(),
      generation: Number.isInteger(raw.generation) && (raw.generation as number) > 0 ? (raw.generation as number) : 0,
      forgotten: true,
    }
  if (typeof raw.blob !== 'string') return null
  try {
    const values = parseValues(JSON.parse(decryptOrEmpty(raw.blob)))
    if (!values) return null
    const generation =
      Number.isInteger(raw.generation) && (raw.generation as number) > 0 ? (raw.generation as number) : 0
    return { values, generation }
  } catch {
    return null
  }
}

function loadLegacy(raw: Record<string, unknown>): LoadedStore | null {
  // Any unreadable entry makes the whole read incomplete; never overwrite it.
  const values = new Map<string, string>()
  for (const [keyId, encrypted] of Object.entries(raw)) {
    if (typeof encrypted !== 'string') return null
    const passphrase = decryptOrEmpty(encrypted)
    if (!passphrase) return null
    values.set(keyId, passphrase)
  }
  return { values, generation: 0 }
}

// eslint-disable-next-line max-lines-per-function -- one store: load, migrate, save, forget
export function createPassphraseStore(file: string): PassphraseStore {
  const backupFile = file + '.bak'
  const write = (values: Map<string, string>, generation = 1): void => {
    const blob = encryptSecret(JSON.stringify(Object.fromEntries(values)), 'keychain_unavailable')
    const contents = JSON.stringify({ v: 2, generation, blob }, null, 2)
    writeAtomic(file, contents)
    // Second encrypted copy: torn/corrupt primary recovers without re-entry.
    writeAtomic(backupFile, contents)
  }
  // Rewrite in the current format: legacy per-entry, or a v2 blob still
  // encrypted with the macOS Keychain (one-time migration, see core/secrets).
  const migrate = (loaded: LoadedStore | null, raw: Record<string, unknown>): void => {
    const stale = raw.v !== 2 ? keychainAvailable() : isLegacySecret(raw.blob as string)
    if (!loaded || !stale || loaded.values.size === 0) return
    try {
      write(loaded.values, loaded.generation || 1)
    } catch {
      /* in-memory map is still correct */
    }
  }
  const loadFile = (target: string, migrateLegacy: boolean): LoadedStore | null | undefined => {
    const raw = readRaw(target)
    if (raw === undefined || raw === null) return raw
    const loaded = raw.v === 2 ? loadV2(raw) : loadLegacy(raw)
    if (migrateLegacy) migrate(loaded, raw)
    return loaded
  }
  // Null when a stored blob exists but cannot be decrypted right now (e.g.
  // Keychain prompt denied): callers must not overwrite it then.
  const loadOrNull = (): LoadedStore | null => {
    const primary = loadFile(file, true)
    if (primary?.forgotten) {
      // A forget tombstone wins over any surviving backup: clean both up.
      try {
        for (const target of [backupFile, backupFile + '.tmp', file, file + '.tmp']) fs.rmSync(target, { force: true })
        fsyncDirectory(path.dirname(file))
      } catch {
        /* tombstone still wins on every later load */
      }
      return { values: new Map(), generation: primary.generation }
    }
    const backup = loadFile(backupFile, false)
    if (!primary && !backup)
      return primary === undefined && backup === undefined ? { values: new Map(), generation: 0 } : null
    // Highest generation wins: a crash between writes can neither lose the
    // newest save nor resurrect an explicitly forgotten passphrase.
    if (backup && (!primary || backup.generation > primary.generation)) {
      try {
        write(backup.values, backup.generation)
      } catch {
        /* recovered in memory */
      }
      return backup
    }
    return primary as LoadedStore
  }
  return {
    load: () => loadOrNull()?.values ?? new Map(),
    save(keyId, passphrase) {
      const loaded = loadOrNull()
      if (!loaded) throw new Error('passphrase_store_unreadable')
      loaded.values.set(keyId, passphrase)
      write(loaded.values, loaded.generation + 1)
    },
    forget(keyId) {
      const loaded = loadOrNull()
      if (!loaded || !loaded.values.delete(keyId)) return
      write(loaded.values, loaded.generation + 1)
    },
    forgetAll() {
      // Crash-safe forget: first overwrite both copies with an empty,
      // generation-bumped store, so a crash between unlinks can never
      // resurrect forgotten passphrases from a surviving backup.
      // Generation must beat every on-disk copy, including a backup whose
      // blob cannot be decrypted right now (loadOrNull null): otherwise a
      // crash between the primary and backup writes lets the older,
      // higher-generation backup resurrect forgotten passphrases.
      const rawGeneration = (target: string): number => {
        const raw = readRaw(target)
        return raw && Number.isInteger(raw.generation) ? (raw.generation as number) : 0
      }
      const generation = Math.max(loadOrNull()?.generation ?? 0, rawGeneration(file), rawGeneration(backupFile)) + 1
      try {
        write(new Map(), generation)
      } catch {
        // Keychain unavailable: an atomic tombstone on the primary makes a
        // crash before the unlinks finish still count as forgotten.
        try {
          writeAtomic(file, JSON.stringify({ v: 2, forgotten: true, generation }))
        } catch {
          /* unlink below is the last resort */
        }
      }
      for (const target of [backupFile, backupFile + '.tmp', file, file + '.tmp']) {
        try {
          fs.rmSync(target, { force: true })
        } catch {
          /* empty-store/tombstone already guarantees forget semantics */
        }
      }
      try {
        fsyncDirectory(path.dirname(file))
      } catch {
        /* tombstone still wins on every later load */
      }
    },
  }
}
