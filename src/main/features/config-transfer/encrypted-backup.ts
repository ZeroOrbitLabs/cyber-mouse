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
/** refuse weak-KDF files: new backups use 18, nothing legitimate is below 14 */
export const MIN_IMPORT_LOG_N = 14
export const MAX_BACKUP_BYTES = 32 * 1024 * 1024
const PAD_BUCKET = 16 * 1024
const MIN_PASSPHRASE = 20
const MAX_PASSPHRASE = 1024

interface LegacyFile {
  format: string
  version: number
  kdf: { name: 'scrypt'; salt: string; N: number; r: number; p: number }
  cipher: { name: 'aes-256-gcm'; iv: string; tag: string; data: string }
}

export function checkBackupPassphrase(passphrase: string): void {
  if (typeof passphrase !== 'string' || passphrase.length > MAX_PASSPHRASE || passphrase.trim().length < MIN_PASSPHRASE)
    throw new Error(
      `Backup passphrase must be at least ${MIN_PASSPHRASE} non-space characters (use the generated multi-word passphrase)`,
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

const b64Length = (value: unknown): number =>
  typeof value === 'string' && /^[A-Za-z0-9+/]+={0,2}$/.test(value) ? Buffer.from(value, 'base64').length : -1

function validScryptParams(N: unknown, r: unknown, p: unknown): boolean {
  if (!Number.isInteger(N) || !Number.isInteger(r) || !Number.isInteger(p)) return false
  const n = N as number
  const rr = r as number
  const pp = p as number
  if (n < 2 ** MIN_IMPORT_LOG_N || n > 2 ** MAX_IMPORT_LOG_N || (n & (n - 1)) !== 0) return false
  if (rr < 1 || rr > 32 || pp < 1 || pp > 16) return false
  return 128 * n * rr * pp <= 512 * 1024 * 1024
}

function validLegacyCipher(cipher: LegacyFile['cipher'] | undefined): boolean {
  if (cipher?.name !== 'aes-256-gcm') return false
  const data = b64Length(cipher.data)
  return b64Length(cipher.iv) === 12 && b64Length(cipher.tag) === 16 && data > 0 && data <= MAX_BACKUP_BYTES
}

function validLegacyHeader(file: LegacyFile): boolean {
  if (!file || typeof file !== 'object') return false
  if (file.format !== BACKUP_FORMAT || file.version !== 1 || file.kdf?.name !== 'scrypt') return false
  const salt = b64Length(file.kdf.salt)
  if (salt < 16 || salt > 64) return false
  return validScryptParams(file.kdf.N, file.kdf.r, file.kdf.p) && validLegacyCipher(file.cipher)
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
    maxmem: 640 * 1024 * 1024,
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
  if (logN === null) throw new Error('Not an encrypted Cyber Mouse backup')
  if (logN > MAX_IMPORT_LOG_N) throw new Error(`Backup KDF work factor too high (logN ${logN}); refusing to import`)
  if (logN < MIN_IMPORT_LOG_N) throw new Error(`Backup KDF work factor too low (logN ${logN}); refusing to import`)
  return raw
}

async function ageDecrypt(bytes: Buffer, passphrase: string): Promise<string> {
  const decrypter = new Decrypter()
  decrypter.addPassphrase(passphrase)
  try {
    return new TextDecoder().decode(await decrypter.decrypt(bytes))
  } catch {
    throw new Error('Wrong backup passphrase or damaged backup file')
  }
}

export async function decryptBackup(input: Uint8Array | string, passphrase: string): Promise<unknown> {
  if (typeof passphrase !== 'string' || !passphrase || passphrase.length > MAX_PASSPHRASE)
    throw new Error('Wrong backup passphrase or damaged backup file')
  const size = typeof input === 'string' ? Buffer.byteLength(input) : input.length
  if (size > MAX_BACKUP_BYTES) throw new Error('Backup file exceeds 32 MB')
  const prepared = ageBytes(input)
  if (typeof prepared === 'string') return legacyDecrypt(prepared, passphrase)
  const plain = await ageDecrypt(prepared, passphrase)
  if (plain.length > MAX_BACKUP_BYTES) throw new Error('Backup payload too large')
  const parsed = JSON.parse(plain) as { data?: unknown; pad?: unknown } | null
  return parsed && typeof parsed === 'object' && 'data' in parsed && 'pad' in parsed ? parsed.data : parsed
}
