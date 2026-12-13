// Lists saved as JSON (saved paths, tunnels, SSH keys): written through a temporary file, with a backup copy that is
// read when the file is damaged. Unreadable data is never replaced by an empty list.
import fs from 'node:fs'
import path from 'node:path'
import { readSealedText, sealText, type CodecSource } from './json-store'

const errorCode = (error: unknown): unknown => (error as NodeJS.ErrnoException | null)?.code

function parse(file: string, codec?: CodecSource): unknown[] {
  const value: unknown = JSON.parse(readSealedText(file, codec, path.basename(file).replace(/\.bak$/, '')))
  if (!Array.isArray(value)) throw new Error('Invalid saved list: ' + file)
  return value
}

/** the list, or its backup when the file is damaged; [] when neither exists */
export function readList(file: string, codec?: CodecSource): unknown[] {
  try {
    return parse(file, codec)
  } catch (error) {
    try {
      return parse(file + '.bak', codec)
    } catch (backupError) {
      const missing = errorCode(error) === 'ENOENT'
      if (missing && errorCode(backupError) === 'ENOENT') return []
      if (missing) throw backupError
    }
    // never replace unreadable data with an empty list on the next save
    throw error
  }
}

/** a readable list is kept as the backup before it is replaced */
function backUp(file: string, codec?: CodecSource): void {
  try {
    parse(file, codec)
    fs.copyFileSync(file, file + '.bak')
  } catch {
    // nothing readable to keep
  }
}

export function writeList(file: string, value: unknown[], codec?: CodecSource): void {
  fs.mkdirSync(path.dirname(file), { recursive: true })
  const temp = file + '.tmp'
  try {
    backUp(file, codec)
    fs.writeFileSync(temp, sealText(JSON.stringify(value, null, 2), codec, path.basename(file)), { mode: 0o600 })
    fs.renameSync(temp, file)
    if (!fs.existsSync(file + '.bak')) fs.copyFileSync(file, file + '.bak')
  } finally {
    if (fs.existsSync(temp)) fs.rmSync(temp)
  }
}
