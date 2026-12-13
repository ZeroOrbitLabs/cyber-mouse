// Secrets at rest: encrypted with the operating system's keychain (Electron safeStorage), stored as base64.
import { safeStorage } from 'electron'

export const keychainAvailable = (): boolean =>
  safeStorage.isEncryptionAvailable() && safeStorage.getSelectedStorageBackend?.() !== 'basic_text'

// Every safeStorage call reads the keychain key again. On macOS an ad-hoc
// signed build (no Apple Developer ID) cannot make "Always Allow" stick, so
// each call can mean another password prompt. Cache both directions for the
// session: a given secret touches the keychain at most once per launch.
const encryptedCache = new Map<string, string>()
const decryptedCache = new Map<string, string>()

export function encryptSecret(value: string, unavailableMessage: string): string {
  if (!keychainAvailable()) throw new Error(unavailableMessage)
  const cached = encryptedCache.get(value)
  if (cached) return cached
  const encrypted = safeStorage.encryptString(value).toString('base64')
  encryptedCache.set(value, encrypted)
  decryptedCache.set(encrypted, value)
  return encrypted
}

export function decryptSecret(value: string | undefined): string | undefined {
  if (!value) return undefined
  const cached = decryptedCache.get(value)
  if (cached !== undefined) return cached
  const decrypted = safeStorage.decryptString(Buffer.from(value, 'base64'))
  decryptedCache.set(value, decrypted)
  return decrypted
}

/** Decrypts, or '' when the value cannot be read anymore (another keychain, a damaged file). */
export function decryptOrEmpty(value: string | undefined): string {
  try {
    return decryptSecret(value) ?? ''
  } catch {
    return ''
  }
}
