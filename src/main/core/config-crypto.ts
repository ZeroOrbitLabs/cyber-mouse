// Fork addition: configuration at rest, sealed with a hybrid key encapsulation.
//
// ML-KEM is a key-encapsulation mechanism, not a cipher: it agrees a shared secret,
// it does not encrypt data. So this is KEM-DEM — ML-KEM-1024 (FIPS 203, the largest
// parameter set) and X25519 each contribute a shared secret, HKDF-SHA-512 combines
// them, and AES-256-GCM encrypts the file. Breaking either leg alone is not enough
// to read a sealed file. The identity's private keys never touch disk in clear:
// they are wrapped by the secret store (core/secrets) in userData, mode 600 —
// on macOS that is a mode-600 local identity file (secret-identity.json),
// NOT the login Keychain (see core/secrets for why). Secrets use
// ML-KEM-768+X25519; the configuration codec here uses ML-KEM-1024+X25519.
// Without a keychain there is no identity and no sealing (legacy plaintext,
// with a persistent banner), rather than a key stored next to the data it
// protects. But when a keychain IS available and identity creation fails,
// sealing fails closed instead of silently downgrading to plaintext. A sealed file that cannot be
// opened is an error, never silently skipped or overwritten. Rollback to an older
// sealed copy and deletion of items are not detected. Sealed files keep their .json
// names, so do not downgrade to a build without sealing: it would misread and
// delete them (see FORK.md).
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js'
import { tightenMode } from './atomic-file'
import {
  assertIdentityMatches,
  decryptSecret,
  encryptSecret,
  isLegacySecret,
  keychainAvailable,
  secretContext,
  type MlKem768,
} from './secrets'

const FORMAT = 'cyber-mouse-sealed'
const INFO = 'cyber-mouse config v1'

export interface ConfigCodec {
  /** plaintext -> sealed envelope (JSON text); aad binds the file to its place */
  seal(plaintext: string, aad: string): string
  /** sealed envelope -> plaintext; throws on tampering or a wrong identity */
  open(sealed: string, aad: string): string
}

interface Identity {
  mlkemPublic: Buffer
  mlkemSecret: Buffer
  xPublic: Buffer
  xSecret: Buffer
}

const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64')
const unb64 = (value: unknown, length: number): Buffer => {
  if (typeof value !== 'string') throw new Error('sealed config: malformed envelope')
  const bytes = Buffer.from(value, 'base64')
  if (bytes.length !== length) throw new Error('sealed config: malformed envelope')
  return bytes
}

export const isSealed = (text: string): boolean => {
  try {
    const parsed: unknown = JSON.parse(text)
    return !!parsed && typeof parsed === 'object' && (parsed as { format?: unknown }).format === FORMAT
  } catch {
    return false
  }
}

function x25519Pair(): { publicKey: Buffer; secretKey: Buffer } {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519')
  const pub = publicKey.export({ format: 'jwk' }) as { x: string }
  const sec = privateKey.export({ format: 'jwk' }) as { d: string }
  return { publicKey: Buffer.from(pub.x, 'base64url'), secretKey: Buffer.from(sec.d, 'base64url') }
}

function x25519Shared(secretKey: Buffer, publicKey: Buffer): Buffer {
  // raw 32-byte keys wrapped in their fixed PKCS8 / SPKI DER prefixes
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

function deriveKey(mlkemSecret: Uint8Array, xSecret: Buffer, transcript: Buffer, aad: string): Buffer {
  const salt = crypto.createHash('sha512').update(transcript).digest()
  const ikm = Buffer.concat([Buffer.from(mlkemSecret), xSecret])
  return Buffer.from(crypto.hkdfSync('sha512', ikm, salt, INFO + ' ' + aad, 32))
}

function codecFor(identity: Identity): ConfigCodec {
  return {
    seal(plaintext, aad) {
      const kem = ml_kem1024.encapsulate(identity.mlkemPublic)
      const ephemeral = x25519Pair()
      const transcript = Buffer.concat([
        Buffer.from(kem.cipherText),
        ephemeral.publicKey,
        identity.mlkemPublic,
        identity.xPublic,
      ])
      const key = deriveKey(kem.sharedSecret, x25519Shared(ephemeral.secretKey, identity.xPublic), transcript, aad)
      const iv = crypto.randomBytes(12)
      const cipher = crypto.createCipheriv('aes-256-gcm', key, iv)
      cipher.setAAD(Buffer.from(aad))
      const data = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()])
      return JSON.stringify(
        {
          format: FORMAT,
          version: 1,
          kem: 'ML-KEM-1024+X25519',
          kemCiphertext: b64(kem.cipherText),
          ephemeralPublic: b64(ephemeral.publicKey),
          iv: b64(iv),
          tag: b64(cipher.getAuthTag()),
          data: b64(data),
        },
        null,
        2,
      )
    },
    open(sealed, aad) {
      const env = JSON.parse(sealed) as Record<string, unknown>
      if (env.format !== FORMAT || env.version !== 1 || env.kem !== 'ML-KEM-1024+X25519')
        throw new Error('sealed config: unsupported envelope')
      const kemCiphertext = unb64(env.kemCiphertext, 1568)
      const ephemeralPublic = unb64(env.ephemeralPublic, 32)
      const transcript = Buffer.concat([kemCiphertext, ephemeralPublic, identity.mlkemPublic, identity.xPublic])
      const key = deriveKey(
        ml_kem1024.decapsulate(kemCiphertext, identity.mlkemSecret),
        x25519Shared(identity.xSecret, ephemeralPublic),
        transcript,
        aad,
      )
      const decipher = crypto.createDecipheriv('aes-256-gcm', key, unb64(env.iv, 12))
      decipher.setAAD(Buffer.from(aad))
      decipher.setAuthTag(unb64(env.tag, 16))
      if (typeof env.data !== 'string') throw new Error('sealed config: malformed envelope')
      return Buffer.concat([decipher.update(Buffer.from(env.data, 'base64')), decipher.final()]).toString('utf8')
    },
  }
}

interface StoredIdentity {
  version: 1
  mlkemPublic: string
  xPublic: string
  /** JSON {mlkemSecret, xSecret} base64, wrapped by the secret store */
  wrappedPrivate: string
}

function generateIdentity(): Identity {
  const kem = ml_kem1024.keygen()
  const x = x25519Pair()
  return {
    mlkemPublic: Buffer.from(kem.publicKey),
    mlkemSecret: Buffer.from(kem.secretKey),
    xPublic: x.publicKey,
    xSecret: x.secretKey,
  }
}

function saveIdentity(file: string, identity: Identity): void {
  const stored: StoredIdentity = {
    version: 1,
    mlkemPublic: b64(identity.mlkemPublic),
    xPublic: b64(identity.xPublic),
    wrappedPrivate: encryptSecret(
      JSON.stringify({ mlkemSecret: b64(identity.mlkemSecret), xSecret: b64(identity.xSecret) }),
      'keychain_unavailable',
      secretContext.configIdentity,
    ),
  }
  fs.mkdirSync(path.dirname(file), { recursive: true })
  // Temp + fsync + link: never partial, and a second instance racing the
  // first launch must not overwrite the identity.
  const temp = file + '.tmp-' + process.pid
  fs.rmSync(temp, { force: true })
  const fd = fs.openSync(temp, 'wx', 0o600)
  try {
    fs.writeFileSync(fd, JSON.stringify(stored, null, 2))
    fs.fsyncSync(fd)
  } finally {
    fs.closeSync(fd)
  }
  try {
    fs.linkSync(temp, file)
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
  } finally {
    fs.rmSync(temp, { force: true })
  }
}

function loadIdentity(file: string): Identity {
  tightenMode(file)
  const stored = JSON.parse(fs.readFileSync(file, 'utf8')) as StoredIdentity
  if (stored.version !== 1) throw new Error('sealed config: unsupported identity')
  const priv = JSON.parse(decryptSecret(stored.wrappedPrivate, secretContext.configIdentity) ?? '') as {
    mlkemSecret: string
    xSecret: string
  }
  // One-time migration off the macOS Keychain (see core/secrets): rewrite
  // the wrapped identity in the local format so later launches never prompt.
  if (isLegacySecret(stored.wrappedPrivate)) {
    try {
      const migrated = {
        ...stored,
        wrappedPrivate: encryptSecret(JSON.stringify(priv), 'keychain_unavailable', secretContext.configIdentity),
      }
      const temp = file + '.tmp-' + process.pid
      fs.rmSync(temp, { force: true })
      const fd = fs.openSync(temp, 'wx', 0o600)
      try {
        fs.writeFileSync(fd, JSON.stringify(migrated, null, 2))
        fs.fsyncSync(fd)
      } finally {
        fs.closeSync(fd)
      }
      fs.renameSync(temp, file)
    } catch {
      fs.rmSync(file + '.tmp-' + process.pid, { force: true })
      /* the in-memory identity is correct; migration retries next launch */
    }
  }
  const identity: Identity = {
    mlkemPublic: unb64(stored.mlkemPublic, 1568),
    xPublic: unb64(stored.xPublic, 32),
    mlkemSecret: unb64(priv.mlkemSecret, 3168),
    xSecret: unb64(priv.xSecret, 32),
  }
  // a swapped public half would seal the configuration to someone else's key
  assertIdentityMatches(identity, ml_kem1024 as unknown as MlKem768)
  return identity
}

/**
 * The codec for the local configuration, or null when sealing is impossible
 * (no OS keychain: legacy plaintext, as before). An existing identity that the
 * keychain can no longer unwrap yields a codec that fails closed: sealed files
 * error instead of being skipped, replaced, or re-sealed under a new identity.
 */
const failClosedCodec = (reason: string): ConfigCodec => {
  const fail = (): never => {
    throw new Error(reason)
  }
  return { seal: fail, open: fail }
}

export function createConfigCodec(userData: string): ConfigCodec | null {
  const file = path.join(userData, 'config-identity.json')
  if (!fs.existsSync(file)) {
    if (!keychainAvailable()) return null
    try {
      const identity = generateIdentity()
      saveIdentity(file, identity)
      return codecFor(identity)
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST')
        // A keychain is available but the identity could not be created:
        // fail closed. Silently writing plaintext here would downgrade the
        // whole configuration without the user ever being told.
        return failClosedCodec(
          'sealed config: identity could not be created (' + (error as Error).message + '); refusing plaintext',
        )
      // another instance created it first: fall through and load theirs
    }
  }
  try {
    return codecFor(loadIdentity(file))
  } catch {
    return failClosedCodec('sealed config: identity cannot be unlocked by this keychain')
  }
}

/** True when this codec can actually seal (not null, not fail-closed). */
export function codecUsable(codec: ConfigCodec | null): boolean {
  if (!codec) return false
  try {
    codec.seal('', 'probe')
    return true
  } catch {
    return false
  }
}
