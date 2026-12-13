// Encrypted configuration backup: the whole configuration (secrets included,
// decrypted from the keychain) sealed with AES-256-GCM under a key derived
// from the backup passphrase with scrypt. The file is portable: it opens on
// any machine with the passphrase. On macOS the export/import actions are
// additionally gated by Touch ID in the IPC layer; Touch ID itself cannot
// encrypt a portable file, so the passphrase is the encryption secret.
import crypto from 'node:crypto'

export const BACKUP_FORMAT = 'cyber-mouse-encrypted-backup'
const MIN_PASSPHRASE = 8

interface BackupFile {
  format: string
  version: number
  created: string
  kdf: { name: 'scrypt'; salt: string; N: number; r: number; p: number }
  cipher: { name: 'aes-256-gcm'; iv: string; tag: string; data: string }
}

type Kdf = BackupFile['kdf']
const derive = (passphrase: string, kdf: Kdf): Buffer =>
  crypto.scryptSync(passphrase, Buffer.from(kdf.salt, 'base64'), 32, {
    N: kdf.N,
    r: kdf.r,
    p: kdf.p,
    maxmem: 128 * 1024 * 1024,
  })

export function encryptBackup(payload: unknown, passphrase: string): string {
  if (!passphrase || passphrase.length < MIN_PASSPHRASE)
    throw new Error(`Backup passphrase must be at least ${MIN_PASSPHRASE} characters`)
  const salt = crypto.randomBytes(16)
  const iv = crypto.randomBytes(12)
  const kdf: Kdf = { name: 'scrypt', salt: salt.toString('base64'), N: 32768, r: 8, p: 1 }
  const key = derive(passphrase, kdf)
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv)
  const data = Buffer.concat([cipher.update(JSON.stringify(payload), 'utf8'), cipher.final()])
  const file: BackupFile = {
    format: BACKUP_FORMAT,
    version: 1,
    created: new Date().toISOString(),
    kdf,
    cipher: {
      name: 'aes-256-gcm',
      iv: iv.toString('base64'),
      tag: cipher.getAuthTag().toString('base64'),
      data: data.toString('base64'),
    },
  }
  return JSON.stringify(file, null, 2)
}

function validHeader(file: BackupFile): boolean {
  if (file.format !== BACKUP_FORMAT || file.version !== 1 || file.kdf?.name !== 'scrypt') return false
  const { N, r, p } = file.kdf
  // refuse absurd KDF parameters from a hostile file
  return N >= 1024 && N <= 262144 && r >= 1 && r <= 32 && p >= 1 && p <= 16
}

export function decryptBackup(text: string, passphrase: string): unknown {
  let file: BackupFile
  try {
    file = JSON.parse(text) as BackupFile
  } catch {
    throw new Error('Not an encrypted Cyber Mouse backup')
  }
  if (!validHeader(file)) throw new Error('Not an encrypted Cyber Mouse backup')
  const key = derive(passphrase, file.kdf)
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
