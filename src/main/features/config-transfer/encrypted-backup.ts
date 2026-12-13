// Encrypted configuration backup: the whole configuration (secrets included,
// decrypted from the keychain) sealed as a standard age passphrase file
// (scrypt + ChaCha20-Poly1305), decryptable with the age CLI alone:
//   age -d backup.age
// The plaintext is padded to a 16 KiB bucket so the file size does not reveal
// how many servers/keys it holds. Legacy AES-256-GCM backups (v1) still import.
// On macOS export/import are additionally gated by device-owner authentication
// in the IPC layer; that gate cannot encrypt a portable file, so the
// passphrase is the encryption secret.
import crypto from 'node:crypto'
import { Decrypter, Encrypter, armor } from 'age-encryption'

export const BACKUP_FORMAT = 'cyber-mouse-encrypted-backup'
/** scrypt logN for new backups (the age default) */
export const BACKUP_LOG_N = 18
/** refuse hostile files whose KDF would hang the import */
export const MAX_IMPORT_LOG_N = 22
const PAD_BUCKET = 16 * 1024
const MIN_PASSPHRASE = 20

interface LegacyFile {
  format: string
  version: number
  kdf: { name: 'scrypt'; salt: string; N: number; r: number; p: number }
  cipher: { name: 'aes-256-gcm'; iv: string; tag: string; data: string }
}

export function checkBackupPassphrase(passphrase: string): void {
  if (!passphrase || passphrase.length < MIN_PASSPHRASE)
    throw new Error(
      `Backup passphrase must be at least ${MIN_PASSPHRASE} characters (use the generated multi-word passphrase)`,
    )
}

/** JSON payload padded to a size bucket with random filler. */
function padded(payload: unknown): string {
  const body = JSON.stringify({ data: payload, pad: '' })
  const target = Math.max(PAD_BUCKET, Math.ceil((body.length + 4096) / PAD_BUCKET) * PAD_BUCKET)
  const pad = crypto
    .randomBytes(Math.max(0, target - body.length))
    .toString('base64')
    .slice(0, target - body.length)
  return JSON.stringify({ data: payload, pad })
}

export async function encryptBackup(payload: unknown, passphrase: string): Promise<Uint8Array> {
  checkBackupPassphrase(passphrase)
  const encrypter = new Encrypter()
  encrypter.setScryptWorkFactor(BACKUP_LOG_N)
  encrypter.setPassphrase(passphrase)
  return encrypter.encrypt(padded(payload))
}

function validLegacyHeader(file: LegacyFile): boolean {
  const { N, r, p } = file.kdf ?? {}
  const kdfOk = N >= 1024 && N <= 262144 && r >= 1 && r <= 32 && p >= 1 && p <= 16
  return file.format === BACKUP_FORMAT && file.version === 1 && file.kdf?.name === 'scrypt' && kdfOk
}

function legacyDecrypt(text: string, passphrase: string): unknown {
  let file: LegacyFile
  try {
    file = JSON.parse(text) as LegacyFile
  } catch {
    throw new Error('Not an encrypted Cyber Mouse backup')
  }
  if (!validLegacyHeader(file)) throw new Error('Not an encrypted Cyber Mouse backup')
  const { N, r, p } = file.kdf
  const key = crypto.scryptSync(passphrase, Buffer.from(file.kdf.salt, 'base64'), 32, {
    N,
    r,
    p,
    maxmem: 128 * 1024 * 1024,
  })
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(file.cipher.iv, 'base64'))
  decipher.setAuthTag(Buffer.from(file.cipher.tag, 'base64'))
  try {
    const plain = Buffer.concat([decipher.update(Buffer.from(file.cipher.data, 'base64')), decipher.final()]).toString(
      'utf8',
    )
    return JSON.parse(plain) as unknown
  } catch {
    throw new Error('Wrong backup passphrase or damaged backup file')
  }
}

/** The scrypt logN declared in an age header, or null when not a passphrase file. */
export function ageScryptLogN(bytes: Uint8Array): number | null {
  const header = Buffer.from(bytes.subarray(0, 4096)).toString('latin1')
  const match = header.match(/-> scrypt \S+ (\d+)/)
  return match ? Number(match[1]) : null
}

function ageBytes(input: Uint8Array | string): Buffer | string {
  const bytes = typeof input === 'string' ? Buffer.from(input, 'utf8') : Buffer.from(input)
  const text = bytes.toString('utf8')
  if (text.trimStart().startsWith('{')) return text
  let raw = bytes
  if (text.includes('BEGIN AGE ENCRYPTED FILE')) {
    try {
      raw = Buffer.from(armor.decode(text))
    } catch {
      throw new Error('Not an encrypted Cyber Mouse backup')
    }
  }
  if (!raw.toString('latin1', 0, 64).startsWith('age-encryption.org/'))
    throw new Error('Not an encrypted Cyber Mouse backup')
  const logN = ageScryptLogN(raw)
  if (logN !== null && logN > MAX_IMPORT_LOG_N)
    throw new Error(`Backup KDF work factor too high (logN ${logN}); refusing to import`)
  return raw
}

export async function decryptBackup(input: Uint8Array | string, passphrase: string): Promise<unknown> {
  const prepared = ageBytes(input)
  if (typeof prepared === 'string') return legacyDecrypt(prepared, passphrase)
  const bytes = prepared
  const decrypter = new Decrypter()
  decrypter.addPassphrase(passphrase)
  let plain: string
  try {
    plain = new TextDecoder().decode(await decrypter.decrypt(bytes))
  } catch {
    throw new Error('Wrong backup passphrase or damaged backup file')
  }
  const parsed = JSON.parse(plain) as unknown
  if (parsed && typeof parsed === 'object' && 'data' in parsed && 'pad' in parsed)
    return (parsed as { data: unknown }).data
  return parsed
}
