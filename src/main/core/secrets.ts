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

const LOCAL_PREFIX = 'cm1:'
const HYBRID_PREFIX = 'cm2:'
const HYBRID_INFO = 'cyber-mouse secret v2 ML-KEM-768+X25519'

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
  encryptedCache.clear()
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
  return {
    mlkemPublic: unb64(stored.mlkemPublic, 1184),
    mlkemSecret: unb64(stored.mlkemSecret, 2400),
    xPublic: unb64(stored.xPublic, 32),
    xSecret: unb64(stored.xSecret, 32),
  }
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

function hybridKey(mlkemSecret: Uint8Array, xSecret: Buffer, transcript: Buffer): Buffer {
  const salt = crypto.createHash('sha512').update(transcript).digest()
  const ikm = Buffer.concat([Buffer.from(mlkemSecret), xSecret])
  return Buffer.from(crypto.hkdfSync('sha512', ikm, salt, HYBRID_INFO, 32))
}

const identityFingerprint = (identity: HybridIdentity): Buffer =>
  crypto.createHash('sha256').update(identity.mlkemPublic).update(identity.xPublic).digest().subarray(0, 8)

function encryptHybrid(value: string): string {
  const identity = loadHybridIdentity(true)
  const kem = ml_kem768.encapsulate(identity.mlkemPublic)
  const ephemeral = x25519Pair()
  const transcript = Buffer.concat([
    Buffer.from(kem.cipherText),
    ephemeral.publicKey,
    identity.mlkemPublic,
    identity.xPublic,
  ])
  const key = hybridKey(kem.sharedSecret, x25519Shared(ephemeral.secretKey, identity.xPublic), transcript)
  const iv = crypto.randomBytes(12)
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv)
  cipher.setAAD(Buffer.from(HYBRID_INFO))
  const data = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()])
  const raw = Buffer.concat([identityFingerprint(identity), Buffer.from(kem.cipherText), ephemeral.publicKey, iv, cipher.getAuthTag(), data])
  return HYBRID_PREFIX + raw.toString('base64')
}

function decryptHybrid(value: string): string {
  const identity = loadHybridIdentity(false)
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
  )
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, raw.subarray(1128, 1140))
  decipher.setAAD(Buffer.from(HYBRID_INFO))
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
  !!value && useLocalKey() && !value.startsWith(HYBRID_PREFIX)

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
    encrypted = useLocalKey() ? encryptHybrid(value) : safeStorage.encryptString(value).toString('base64')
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
  let decrypted: string
  if (useLocalKey() && value.startsWith(HYBRID_PREFIX)) decrypted = decryptHybrid(value)
  else if (useLocalKey() && value.startsWith(LOCAL_PREFIX)) decrypted = decryptLocal(value)
  else decrypted = safeStorage.decryptString(Buffer.from(value, 'base64'))
  decryptedCache.set(value, decrypted)
  // A legacy blob that just decrypted is re-encrypted in the hybrid format
  // in memory, so any store that rewrites itself migrates off the Keychain.
  // Only this migration may create the identity during a decrypt call;
  // decrypting a cm2: blob never creates one.
  if (isLegacySecret(value)) {
    try {
      const migrated = encryptHybrid(decrypted)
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
