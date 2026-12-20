// Secrets at rest, encrypted and stored as base64.
//
// macOS: a local AES-256-GCM key in a mode-600 file in userData, NOT the
// login Keychain. The release identity is a self-signed certificate with no
// Apple Team ID; macOS matches Keychain partition lists by team ID and falls
// back to the build's code hash without one, so "Always Allow" for the
// Electron safeStorage item ("Cyber Mouse Safe Storage") does not persist
// and the password prompt returns on every launch. A 0600 key file never
// prompts. Trade-off, stated plainly: another process running as the same
// user could read the key file, where the Keychain would have asked first.
// Legacy safeStorage blobs still decrypt (one last prompt) and callers that
// rewrite their store migrate them to the local format; new secrets are
// always written in the local format on macOS.
//
// Other platforms keep Electron safeStorage (DPAPI / libsecret), which does
// not prompt.
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { safeStorage } from 'electron'

const LOCAL_PREFIX = 'cm1:'

let storeDir: string | undefined
let storePlatform: string = process.platform
let localKey: Buffer | undefined

/** Called once from the composition root with the userData directory. */
export function initSecrets(userData: string, platform: string = process.platform): void {
  storeDir = userData
  storePlatform = platform
  localKey = undefined
}

const useLocalKey = (): boolean => storePlatform === 'darwin'

function keyFile(): string {
  if (!storeDir) throw new Error('secret store not initialised')
  return path.join(storeDir, 'secret-key')
}

function readLocalKey(): Buffer | undefined {
  try {
    const key = fs.readFileSync(keyFile())
    if (key.length !== 32) throw new Error('secret key file is damaged')
    return key
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined
    throw error
  }
}

/** create: only encryption may create the key; decryption never invents one */
function loadLocalKey(create: boolean): Buffer {
  if (localKey) return localKey
  const existing = readLocalKey()
  if (existing) return (localKey = existing)
  if (!create) throw new Error('secret key file is missing; stored secrets cannot be read')
  const key = crypto.randomBytes(32)
  const file = keyFile()
  fs.mkdirSync(path.dirname(file), { recursive: true })
  // Write a temp file and link it into place: the key file is never partial,
  // and a second instance racing the first launch keeps the winner's key.
  const temp = file + '.tmp-' + process.pid
  fs.rmSync(temp, { force: true })
  fs.writeFileSync(temp, key, { mode: 0o600, flag: 'wx' })
  try {
    fs.linkSync(temp, file)
    localKey = key
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
    const winner = readLocalKey()
    if (!winner) throw new Error('secret key file is damaged', { cause: error })
    localKey = winner
  } finally {
    fs.rmSync(temp, { force: true })
  }
  return localKey
}

function encryptLocal(value: string): string {
  const iv = crypto.randomBytes(12)
  const cipher = crypto.createCipheriv('aes-256-gcm', loadLocalKey(true), iv)
  const data = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()])
  return LOCAL_PREFIX + Buffer.concat([iv, cipher.getAuthTag(), data]).toString('base64')
}

function decryptLocal(value: string): string {
  const raw = Buffer.from(value.slice(LOCAL_PREFIX.length), 'base64')
  if (raw.length < 12 + 16) throw new Error('damaged secret')
  const decipher = crypto.createDecipheriv('aes-256-gcm', loadLocalKey(false), raw.subarray(0, 12))
  decipher.setAuthTag(raw.subarray(12, 28))
  return Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]).toString('utf8')
}

export const keychainAvailable = (): boolean =>
  useLocalKey() || (safeStorage.isEncryptionAvailable() && safeStorage.getSelectedStorageBackend?.() !== 'basic_text')

/** True for a blob written by the old macOS Keychain (safeStorage) format. */
export const isLegacySecret = (value: string | undefined): boolean =>
  !!value && useLocalKey() && !value.startsWith(LOCAL_PREFIX)

// Cache both directions for the session: a given secret touches the legacy
// Keychain at most once per launch while it is being migrated.
const encryptedCache = new Map<string, string>()
const decryptedCache = new Map<string, string>()

export function encryptSecret(value: string, unavailableMessage: string): string {
  if (!keychainAvailable()) throw new Error(unavailableMessage)
  const cached = encryptedCache.get(value)
  if (cached) return cached
  let encrypted: string
  try {
    encrypted = useLocalKey() ? encryptLocal(value) : safeStorage.encryptString(value).toString('base64')
  } catch (error) {
    throw new Error(unavailableMessage, { cause: error })
  }
  encryptedCache.set(value, encrypted)
  decryptedCache.set(encrypted, value)
  return encrypted
}

export function decryptSecret(value: string | undefined): string | undefined {
  if (!value) return undefined
  const cached = decryptedCache.get(value)
  if (cached !== undefined) return cached
  const decrypted =
    useLocalKey() && value.startsWith(LOCAL_PREFIX)
      ? decryptLocal(value)
      : safeStorage.decryptString(Buffer.from(value, 'base64'))
  decryptedCache.set(value, decrypted)
  // A legacy blob that just decrypted is re-encrypted in the local format
  // in memory, so any store that rewrites itself migrates off the Keychain.
  if (isLegacySecret(value)) {
    try {
      const migrated = encryptLocal(decrypted)
      encryptedCache.set(decrypted, migrated)
      decryptedCache.set(migrated, decrypted)
    } catch {
      /* migration is best-effort; the decrypted secret is still returned */
    }
  }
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
