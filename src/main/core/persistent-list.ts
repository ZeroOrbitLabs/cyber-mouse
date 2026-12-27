// Lists saved as JSON (saved paths, tunnels, SSH keys): atomic writes with a
// backup copy that is read when the file is damaged. Unreadable data is never
// replaced by an empty list; a corrupt primary recovered from the backup is
// quarantined and reported, never silently deleted.
import fs from 'node:fs'
import path from 'node:path'
import { quarantineFile, writeFileAtomicSync } from './atomic-file'
import { readSealedTextInfo, sealText, type CodecSource, type StoreOptions } from './json-store'

const errorCode = (error: unknown): unknown => (error as NodeJS.ErrnoException | null)?.code

function parse(file: string, codec?: CodecSource, allowPlaintext = false): { items: unknown[]; sealed: boolean } {
  const { text, sealed } = readSealedTextInfo(file, codec, path.basename(file).replace(/\.bak$/, ''), allowPlaintext)
  const value: unknown = JSON.parse(text)
  if (!Array.isArray(value)) throw new Error('Invalid saved list: ' + file)
  return { items: value, sealed }
}

export interface ListRead {
  items: unknown[]
  /** the file on disk is plaintext while a codec is active: reseal needed */
  plaintext: boolean
}

/** the list, or its backup when the file is damaged; [] when neither exists */
export function readListInfo(file: string, codec?: CodecSource, options: StoreOptions = {}): ListRead {
  const allow = options.allowPlaintext?.() ?? false
  try {
    const { items, sealed } = parse(file, codec, allow)
    return { items, plaintext: !sealed && !!codec?.() }
  } catch (error) {
    return readBackup(file, codec, allow, error)
  }
}

function readBackup(file: string, codec: CodecSource | undefined, allow: boolean, error: unknown): ListRead {
  try {
    const { items, sealed } = parse(file + '.bak', codec, allow)
    if (errorCode(error) !== 'ENOENT') {
      const quarantined = quarantineFile(file)
      console.error(`Saved list ${file} was corrupt; recovered from backup, original preserved at ${quarantined}`)
    }
    return { items, plaintext: !sealed && !!codec?.() }
  } catch (backupError) {
    const missing = errorCode(error) === 'ENOENT'
    if (missing && errorCode(backupError) === 'ENOENT') return { items: [], plaintext: false }
    if (missing) throw backupError
  }
  throw error
}

export function readList(file: string, codec?: CodecSource, options: StoreOptions = {}): unknown[] {
  return readListInfo(file, codec, options).items
}

export function writeList(file: string, value: unknown[], codec?: CodecSource, options: StoreOptions = {}): void {
  const allow = options.allowPlaintext?.() ?? false
  try {
    parse(file, codec, allow)
    writeFileAtomicSync(file + '.bak', fs.readFileSync(file))
  } catch (error) {
    if (errorCode(error) !== 'ENOENT' && fs.existsSync(file)) {
      const quarantined = quarantineFile(file)
      console.error(`Saved list ${file} was corrupt before writing; preserved at ${quarantined}`)
    }
  }
  writeFileAtomicSync(file, sealText(JSON.stringify(value, null, 2), codec, path.basename(file)))
  if (!fs.existsSync(file + '.bak')) writeFileAtomicSync(file + '.bak', fs.readFileSync(file))
}
