// Fork addition: opt-in persistence of key passphrases, encrypted with the OS keychain
// (Electron safeStorage via core/secrets), in a mode-600 file in userData. Refuses to
// store when the keychain is unavailable, like every other secret in Cyber Mouse.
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

export function createPassphraseStore(file: string): PassphraseStore {
  const read = (): Record<string, string> => {
    try {
      const parsed: unknown = JSON.parse(fs.readFileSync(file, 'utf8'))
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {}
      return Object.fromEntries(
        Object.entries(parsed).filter((entry): entry is [string, string] => typeof entry[1] === 'string'),
      )
    } catch {
      return {}
    }
  }
  const write = (values: Record<string, string>): void => {
    fs.mkdirSync(path.dirname(file), { recursive: true })
    const temp = file + '.tmp'
    fs.rmSync(temp, { force: true })
    fs.writeFileSync(temp, JSON.stringify(values, null, 2), { mode: 0o600 })
    fs.renameSync(temp, file)
    fs.chmodSync(file, 0o600)
  }
  return {
    load() {
      const loaded = new Map<string, string>()
      const stored = read()
      const kept: Record<string, string> = {}
      for (const [keyId, encrypted] of Object.entries(stored)) {
        const passphrase = decryptOrEmpty(encrypted)
        if (passphrase) {
          loaded.set(keyId, passphrase)
          kept[keyId] = encrypted
        }
      }
      // prune entries this keychain can no longer read, so they do not linger
      if (keychainAvailable() && Object.keys(kept).length !== Object.keys(stored).length) {
        try {
          write(kept)
        } catch {
          // read-only userData: the in-memory map is still correct
        }
      }
      return loaded
    },
    save(keyId, passphrase) {
      // encryptSecret throws when the keychain is unavailable: nothing is stored in clear
      const encrypted = encryptSecret(passphrase, 'keychain_unavailable')
      write({ ...read(), [keyId]: encrypted })
    },
    forget(keyId) {
      const values = read()
      if (!(keyId in values)) return
      delete values[keyId]
      write(values)
    },
    forgetAll() {
      fs.rmSync(file, { force: true })
      fs.rmSync(file + '.tmp', { force: true })
    },
  }
}
