// Saved items: one JSON file per item in a folder (servers/, actions/), or a whole list in one file.
//
// Durability and trust rules (H3/H4):
// - every write is atomic (temp + fsync + rename, mode 0600); a save writes
//   all items first and only then removes the files of deleted items;
// - item ids are UUIDs and the resolved file path must stay inside the
//   folder — an id like ../secret-identity can never redirect a write;
// - with a sealing codec active, plaintext is refused once the store's
//   one-time migration is done (see sealed-stores.ts), so a writer to a
//   shared configuration folder cannot inject records;
// - a corrupt or unreadable file is an error naming the file, never a
//   silent skip that the next save would turn into a deletion.
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { ensurePrivateDir, fsyncDirectory, writeFileAtomicSync } from './atomic-file'
import { isSealed, type ConfigCodec } from './config-crypto'

/** The sealing codec for this store now, or null for legacy plaintext (no keychain). */
export type CodecSource = () => ConfigCodec | null

export interface StoreOptions {
  /** one-time migration window: plaintext files are still accepted */
  allowPlaintext?: () => boolean
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
export const isItemId = (id: unknown): id is string => typeof id === 'string' && UUID.test(id)

export interface ReadResult {
  text: string
  sealed: boolean
}

/** Reads one file: sealed files are opened; plaintext passes only in the migration window. */
export function readSealedTextInfo(
  file: string,
  codec: CodecSource | undefined,
  aad: string,
  allowPlaintext = false,
): ReadResult {
  const text = fs.readFileSync(file, 'utf8')
  if (!isSealed(text)) {
    if (codec?.() && !allowPlaintext)
      throw new Error(
        `Refusing plaintext configuration file ${file}: this store was already migrated to sealed storage. ` +
          'Restore an encrypted backup instead of copying plaintext files into the configuration folder.',
      )
    return { text, sealed: false }
  }
  const active = codec?.()
  if (!active) throw new Error('sealed config: no identity available to open ' + aad)
  return { text: active.open(text, aad), sealed: true }
}

export function readSealedText(
  file: string,
  codec: CodecSource | undefined,
  aad: string,
  allowPlaintext = false,
): string {
  return readSealedTextInfo(file, codec, aad, allowPlaintext).text
}

export function sealText(text: string, codec: CodecSource | undefined, aad: string): string {
  return codec?.()?.seal(text, aad) ?? text
}

interface Ordered {
  id: string
  order?: number
}

/** The file for an item id, guaranteed inside the folder. */
function itemFile(dir: string, id: string): string {
  if (!isItemId(id)) throw new Error(`Invalid item id (not a UUID): ${JSON.stringify(String(id).slice(0, 64))}`)
  const file = path.resolve(dir, id + '.json')
  if (path.dirname(file) !== path.resolve(dir)) throw new Error('Item id escapes the configuration folder')
  return file
}

function validateItemShape(item: Ordered, file: string, full: string): void {
  if (!item || typeof item !== 'object' || typeof item.id !== 'string' || !item.id)
    throw new Error(`Configuration file has no valid id and was preserved untouched: ${full}`)
  if (file !== item.id + '.json')
    throw new Error(`Configuration file name does not match its item id; preserved untouched: ${full}`)
}

/** A folder holding one <uuid>.json file per item, read back in their saved order. */
export class ItemFolder<T extends Ordered> {
  /** a plaintext (or legacy-id) file was seen on the last load: reseal needed */
  plaintextSeen = false
  /** legacy non-UUID ids remapped on the last load: old id -> new UUID */
  readonly remappedIds = new Map<string, string>()

  constructor(
    private readonly dir: () => string,
    private readonly codec?: CodecSource,
    private readonly options: StoreOptions = {},
  ) {}

  load(): T[] {
    const dir = this.dir()
    this.plaintextSeen = false
    this.remappedIds.clear()
    if (!fs.existsSync(dir)) return []
    const items: T[] = []
    const seen = new Set<string>()
    for (const file of fs.readdirSync(dir).filter(f => f.endsWith('.json'))) {
      const item = this.loadOne(dir, file)
      if (seen.has(item.id)) throw new Error(`Duplicate configuration item id ${item.id} in ${dir}`)
      seen.add(item.id)
      items.push(item)
    }
    return items.sort((a, b) => (a.order ?? 0) - (b.order ?? 0))
  }

  private loadOne(dir: string, file: string): T {
    const full = path.join(dir, file)
    if (!fs.lstatSync(full).isFile()) throw new Error(`Configuration entry is not a regular file: ${full}`)
    const { text, sealed } = readSealedTextInfo(
      full,
      this.codec,
      path.basename(dir) + '/' + file,
      this.options.allowPlaintext?.() ?? false,
    )
    if (!sealed && this.codec?.()) this.plaintextSeen = true
    let item: T
    try {
      item = JSON.parse(text) as T
    } catch {
      throw new Error(`Configuration file is corrupt and was preserved untouched: ${full}`)
    }
    validateItemShape(item, file, full)
    if (!isItemId(item.id)) {
      const fresh = crypto.randomUUID()
      this.remappedIds.set(item.id, fresh)
      this.plaintextSeen = true
      return { ...item, id: fresh }
    }
    return item
  }

  /** Writes every item (with its position), then removes the files of items that are gone. */
  save(items: T[]): void {
    const dir = this.dir()
    const files = items.map(item => itemFile(dir, item.id))
    ensurePrivateDir(dir)
    items.forEach((item, order) =>
      writeFileAtomicSync(
        files[order] as string,
        sealText(JSON.stringify({ ...item, order }, null, 2), this.codec, path.basename(dir) + '/' + item.id + '.json'),
      ),
    )
    const keep = new Set(items.map(item => item.id + '.json'))
    let removed = false
    for (const file of fs.readdirSync(dir)) {
      if (!file.endsWith('.json') || keep.has(file)) continue
      if (!isItemId(file.slice(0, -'.json'.length)) && !this.remappedIds.has(file.slice(0, -'.json'.length))) {
        console.warn(`Preserving unrecognised configuration file: ${path.join(dir, file)}`)
        continue
      }
      fs.rmSync(path.join(dir, file))
      removed = true
    }
    if (removed) fsyncDirectory(dir)
    this.plaintextSeen = false
  }
}

/** A whole list in one JSON file; a corrupt file is an error, never the fallback. */
export class JsonFile<T> {
  plaintextSeen = false

  constructor(
    private readonly file: () => string,
    private readonly codec?: CodecSource,
    private readonly options: StoreOptions = {},
  ) {}

  read(fallback: T): T {
    const file = this.file()
    this.plaintextSeen = false
    if (!fs.existsSync(file)) return fallback
    const { text, sealed } = readSealedTextInfo(
      file,
      this.codec,
      path.basename(file),
      this.options.allowPlaintext?.() ?? false,
    )
    if (!sealed && this.codec?.()) this.plaintextSeen = true
    try {
      return JSON.parse(text) as T
    } catch {
      throw new Error(`Configuration file is corrupt and was preserved untouched: ${file}`)
    }
  }

  write(value: T, mode = 0o600): void {
    const file = this.file()
    writeFileAtomicSync(file, sealText(JSON.stringify(value, null, 2), this.codec, path.basename(file)), mode)
    this.plaintextSeen = false
  }
}
