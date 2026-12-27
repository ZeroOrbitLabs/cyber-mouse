// Secrets at rest, encrypted and stored as base64.
//
// macOS: hybrid envelope encryption (X25519 + ML-KEM-768 KEM, HKDF-SHA-512,
// AES-256-GCM data) with the private identity in a mode-600 file in userData,
// NOT the login Keychain. The release identity is a self-signed certificate with no
// Apple Team ID; macOS matches Keychain partition lists by team ID and falls
// back to the build's code hash without one, so "Always Allow" for the
// Electron safeStorage item ("Cyber Mouse Safe Storage") does not persist
// and the password prompt returns on every launch. A 0600 key file never
// prompts. Trade-off, stated plainly: another process running as the same
// user could read the key file, where the Keychain would have asked first.
// Legacy safeStorage blobs still decrypt (one last prompt) and v2.5.18 cm1:
// blobs still decrypt with the old local key; callers that rewrite their
// store migrate both to the hybrid cm2: format. New secrets are always
// written hybrid on macOS. Hybrid protects captured files against future
// quantum decryption; it does NOT stop a same-user process reading the
// private identity file. That file is a temporary home until the private
// key can live on a YubiKey/PIV token: the identity file carries a provider
// field so token storage can replace local-file storage without changing
// the cm2: envelope format.
//
// Other platforms keep Electron safeStorage (DPAPI / libsecret), which does
// not prompt.
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { safeStorage } from 'electron'
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js'
import { tightenMode } from './atomic-file'

const LOCAL_PREFIX = 'cm1:'
const HYBRID_PREFIX = 'cm2:'
/** cm3: like cm2, but the AES-GCM AAD and HKDF info bind the blob to its context
 * (which server/field it belongs to), so a blob copied into another record —
 * e.g. a database password pasted into an attacker server — does not decrypt. */
const BOUND_PREFIX = 'cm3:'
const HYBRID_INFO = 'cyber-mouse secret v2 ML-KEM-768+X25519'

/** Contexts binding a secret blob to its place. Old cm1:/cm2:/Keychain blobs
 * carry no context; they decrypt once and are re-encrypted bound on rewrite. */
export const secretContext = {
  serverPass: (serverId: string) => `server:${serverId}:pass`,
  serverProxyPass: (serverId: string) => `server:${serverId}:proxyPass`,
  serverToken: (serverId: string) => `server:${serverId}:token`,
  dbLogin: (serverId: string, instanceId: string) => `db-login:${serverId}:${instanceId}`,
  keyPassphrases: 'key-passphrases',
  configIdentity: 'config-identity',
} as const

let storeDir: string | undefined
let storePlatform: string = process.platform
let localKey: Buffer | undefined
let hybridIdentity: HybridIdentity | undefined

/** Called once from the composition root with the userData directory. */
export function initSecrets(userData: string, platform: string = process.platform): void {
  storeDir = userData
  storePlatform = platform
  localKey = undefined
  hybridIdentity = undefined
  decryptedCache.clear()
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
    tightenMode(keyFile())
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

interface HybridIdentity {
  mlkemPublic: Buffer
  mlkemSecret: Buffer
  xPublic: Buffer
  xSecret: Buffer
}

const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64')
const unb64 = (value: unknown, length: number): Buffer => {
  if (typeof value !== 'string') throw new Error('secret identity file is damaged')
  const bytes = Buffer.from(value, 'base64')
  if (bytes.length !== length) throw new Error('secret identity file is damaged')
  return bytes
}

function identityFile(): string {
  if (!storeDir) throw new Error('secret store not initialised')
  return path.join(storeDir, 'secret-identity.json')
}

function x25519Pair(): { publicKey: Buffer; secretKey: Buffer } {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519')
  const pub = publicKey.export({ format: 'jwk' }) as { x: string }
  const sec = privateKey.export({ format: 'jwk' }) as { d: string }
  return { publicKey: Buffer.from(pub.x, 'base64url'), secretKey: Buffer.from(sec.d, 'base64url') }
}

function x25519Shared(secretKey: Buffer, publicKey: Buffer): Buffer {
  const priv = crypto.createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), secretKey]),
    format: 'der',
    type: 'pkcs8',
  })
  const pub = crypto.createPublicKey({
    key: Buffer.concat([Buffer.from('302a300506032b656e032100', 'hex'), publicKey]),
    format: 'der',
    type: 'spki',
  })
  return crypto.diffieHellman({ privateKey: priv, publicKey: pub })
}

/** The public half derived from an X25519 secret key. */
export function x25519PublicFromSecret(secretKey: Buffer): Buffer {
  const priv = crypto.createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), secretKey]),
    format: 'der',
    type: 'pkcs8',
  })
  const pub = crypto.createPublicKey(priv).export({ format: 'jwk' }) as { x: string }
  return Buffer.from(pub.x, 'base64url')
}

/** A swapped public half would seal secrets to someone else's key: refuse. */
export type MlKem768 = typeof ml_kem768

export function assertIdentityMatches(identity: HybridIdentity, kemImpl: typeof ml_kem768 = ml_kem768): void {
  if (!x25519PublicFromSecret(identity.xSecret).equals(identity.xPublic))
    throw new Error('secret identity file is damaged: X25519 public/private mismatch')
  const kem = kemImpl.encapsulate(identity.mlkemPublic)
  const shared = kemImpl.decapsulate(kem.cipherText, identity.mlkemSecret)
  if (!Buffer.from(shared).equals(Buffer.from(kem.sharedSecret)))
    throw new Error('secret identity file is damaged: ML-KEM public/private mismatch')
}

function readHybridIdentity(): HybridIdentity | undefined {
  let text: string
  try {
    text = fs.readFileSync(identityFile(), 'utf8')
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined
    throw error
  }
  // A restore/copy may have widened the mode; tighten before trusting it.
  try {
    if (fs.statSync(identityFile()).mode & 0o077) fs.chmodSync(identityFile(), 0o600)
  } catch {
    /* best-effort; the identity itself is still usable */
  }
  const stored = JSON.parse(text) as Record<string, unknown>
  if (stored.version !== 1 || stored.provider !== 'local-file' || stored.kem !== 'ML-KEM-768+X25519')
    throw new Error('secret identity file is unsupported')
  const identity: HybridIdentity = {
    mlkemPublic: unb64(stored.mlkemPublic, 1184),
    mlkemSecret: unb64(stored.mlkemSecret, 2400),
    xPublic: unb64(stored.xPublic, 32),
    xSecret: unb64(stored.xSecret, 32),
  }
  assertIdentityMatches(identity)
  return identity
}

/** create: only encryption may create the identity; decryption never invents one */
function loadHybridIdentity(create: boolean): HybridIdentity {
  if (hybridIdentity) return hybridIdentity
  const existing = readHybridIdentity()
  if (existing) return (hybridIdentity = existing)
  if (!create) throw new Error('secret identity file is missing; stored secrets cannot be read')
  const kem = ml_kem768.keygen()
  const x = x25519Pair()
  const identity: HybridIdentity = {
    mlkemPublic: Buffer.from(kem.publicKey),
    mlkemSecret: Buffer.from(kem.secretKey),
    xPublic: x.publicKey,
    xSecret: x.secretKey,
  }
  const file = identityFile()
  fs.mkdirSync(path.dirname(file), { recursive: true })
  const stored = JSON.stringify(
    {
      version: 1,
      provider: 'local-file',
      kem: 'ML-KEM-768+X25519',
      mlkemPublic: b64(identity.mlkemPublic),
      mlkemSecret: b64(identity.mlkemSecret),
      xPublic: b64(identity.xPublic),
      xSecret: b64(identity.xSecret),
    },
    null,
    2,
  )
  // Temp file + link into place, as with the cm1 key: never partial, and a
  // second instance racing the first launch keeps the winner's identity.
  const temp = file + '.tmp-' + process.pid
  fs.rmSync(temp, { force: true })
  const fd = fs.openSync(temp, 'wx', 0o600)
  try {
    fs.writeFileSync(fd, stored)
    fs.fsyncSync(fd)
  } finally {
    fs.closeSync(fd)
  }
  try {
    fs.linkSync(temp, file)
    // Persist the directory entry too: cm2 blobs saved after this must never
    // outlive the identity that opens them.
    try {
      const dirFd = fs.openSync(path.dirname(file), 'r')
      try {
        fs.fsyncSync(dirFd)
      } finally {
        fs.closeSync(dirFd)
      }
    } catch {
      /* directory fsync unsupported here; the file itself is fsynced */
    }
    hybridIdentity = identity
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
    const winner = readHybridIdentity()
    if (!winner) throw new Error('secret identity file is damaged', { cause: error })
    hybridIdentity = winner
  } finally {
    fs.rmSync(temp, { force: true })
  }
  return hybridIdentity
}

function hybridKey(mlkemSecret: Uint8Array, xSecret: Buffer, transcript: Buffer, context?: string): Buffer {
  const salt = crypto.createHash('sha512').update(transcript).digest()
  const ikm = Buffer.concat([Buffer.from(mlkemSecret), xSecret])
  const info = context ? `${HYBRID_INFO}|${context}` : HYBRID_INFO
  return Buffer.from(crypto.hkdfSync('sha512', ikm, salt, info, 32))
}

const aadOf = (context?: string): Buffer => Buffer.from(context ? `${HYBRID_INFO}|${context}` : HYBRID_INFO)

const identityFingerprint = (identity: HybridIdentity): Buffer =>
  crypto.createHash('sha256').update(identity.mlkemPublic).update(identity.xPublic).digest().subarray(0, 8)

function encryptHybrid(value: string, context?: string): string {
  const identity = loadHybridIdentity(true)
  const kem = ml_kem768.encapsulate(identity.mlkemPublic)
  const ephemeral = x25519Pair()
  const transcript = Buffer.concat([
    Buffer.from(kem.cipherText),
    ephemeral.publicKey,
    identity.mlkemPublic,
    identity.xPublic,
  ])
  const key = hybridKey(kem.sharedSecret, x25519Shared(ephemeral.secretKey, identity.xPublic), transcript, context)
  const iv = crypto.randomBytes(12)
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv)
  cipher.setAAD(aadOf(context))
  const data = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()])
  const raw = Buffer.concat([
    identityFingerprint(identity),
    Buffer.from(kem.cipherText),
    ephemeral.publicKey,
    iv,
    cipher.getAuthTag(),
    data,
  ])
  return (context ? BOUND_PREFIX : HYBRID_PREFIX) + raw.toString('base64')
}

function decryptHybrid(value: string, context?: string): string {
  const identity = loadHybridIdentity(false)
  const bound = value.startsWith(BOUND_PREFIX)
  if (bound && !context) throw new Error('secret is bound to a context; refusing to decrypt without it')
  const raw = Buffer.from(value.slice(HYBRID_PREFIX.length), 'base64')
  if (raw.length < 8 + 1088 + 32 + 12 + 16) throw new Error('damaged secret')
  if (!raw.subarray(0, 8).equals(identityFingerprint(identity)))
    throw new Error('secret identity was replaced; this secret cannot be read')
  const kemCiphertext = raw.subarray(8, 1096)
  const ephemeralPublic = raw.subarray(1096, 1128)
  const transcript = Buffer.concat([kemCiphertext, ephemeralPublic, identity.mlkemPublic, identity.xPublic])
  const key = hybridKey(
    ml_kem768.decapsulate(kemCiphertext, identity.mlkemSecret),
    x25519Shared(identity.xSecret, ephemeralPublic),
    transcript,
    bound ? context : undefined,
  )
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, raw.subarray(1128, 1140))
  decipher.setAAD(aadOf(bound ? context : undefined))
  decipher.setAuthTag(raw.subarray(1140, 1156))
  return Buffer.concat([decipher.update(raw.subarray(1156)), decipher.final()]).toString('utf8')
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
  !!value && useLocalKey() && !value.startsWith(BOUND_PREFIX)

/** True when the blob is in the current context-bound format (or no local key is in use). */
export const isBoundSecret = (value: string | undefined): boolean =>
  !value || !useLocalKey() || value.startsWith(BOUND_PREFIX)

// Decrypted values are cached for the session (bounded), so a legacy blob
// touches the Keychain at most once per launch while it is being migrated.
// Ciphertexts are never reused: the same plaintext encrypts differently
// every time. Forget clears this cache (clearSecretCaches).
const decryptedCache = new Map<string, string>()
const MAX_DECRYPTED_CACHE = 512

export function clearSecretCaches(): void {
  decryptedCache.clear()
}

export function encryptSecret(value: string, unavailableMessage: string, context?: string): string {
  if (!keychainAvailable()) throw new Error(unavailableMessage)
  try {
    const encrypted = useLocalKey()
      ? encryptHybrid(value, context)
      : safeStorage.encryptString(value).toString('base64')
    decryptedCache.set(`${context ?? ''}\0${encrypted}`, value)
    return encrypted
  } catch (error) {
    throw new Error(unavailableMessage, { cause: error })
  }
}

export function decryptSecret(value: string | undefined, context?: string): string | undefined {
  if (!value) return undefined
  const cacheKey = `${context ?? ''}\0${value}`
  const cached = decryptedCache.get(cacheKey)
  if (cached !== undefined) return cached
  let decrypted: string
  if (useLocalKey() && (value.startsWith(HYBRID_PREFIX) || value.startsWith(BOUND_PREFIX)))
    decrypted = decryptHybrid(value, context)
  else if (useLocalKey() && value.startsWith(LOCAL_PREFIX)) decrypted = decryptLocal(value)
  else decrypted = safeStorage.decryptString(Buffer.from(value, 'base64'))
  if (decryptedCache.size >= MAX_DECRYPTED_CACHE) decryptedCache.clear()
  decryptedCache.set(cacheKey, decrypted)
  return decrypted
}

/**
 * Re-encrypts a legacy/cm2 blob in the current context-bound format.
 * Returns the original blob unchanged when it is already bound or cannot be
 * decrypted right now (migration retries on a later launch; the secret is
 * never replaced by an empty value).
 */
export function migrateSecret(value: string | undefined, context: string): string | undefined {
  if (!value || isBoundSecret(value)) return value
  try {
    const plain = decryptSecret(value, context)
    return plain === undefined ? value : encryptSecret(plain, 'keychain_unavailable', context)
  } catch {
    return value
  }
}

/** Decrypts, or '' when the value cannot be read anymore (another keychain, a damaged file). */
export function decryptOrEmpty(value: string | undefined, context?: string): string {
  try {
    return decryptSecret(value, context) ?? ''
  } catch {
    return ''
  }
}
