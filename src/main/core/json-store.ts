// Saved items: one JSON file per item in a folder (servers/, actions/), or a whole list in one file.
import fs from 'node:fs'
import path from 'node:path'
import { isSealed, type ConfigCodec } from './config-crypto'

/** The sealing codec for this store now, or null for legacy plaintext. */
export type CodecSource = () => ConfigCodec | null

/** Reads one file: sealed files are opened (and error when they cannot be), plain JSON passes through. */
export function readSealedText(file: string, codec: CodecSource | undefined, aad: string): string {
  const text = fs.readFileSync(file, 'utf8')
  if (!isSealed(text)) return text
  const active = codec?.()
  if (!active) throw new Error('sealed config: no identity available to open ' + aad)
  return active.open(text, aad)
}

export function sealText(text: string, codec: CodecSource | undefined, aad: string): string {
  return codec?.()?.seal(text, aad) ?? text
}

interface Ordered {
  id: string
  order?: number
}

/** A folder holding one <id>.json file per item, read back in their saved order. */
export class ItemFolder<T extends Ordered> {
  constructor(
    private readonly dir: () => string,
    private readonly codec?: CodecSource,
  ) {}

  load(): T[] {
    const dir = this.dir()
    if (!fs.existsSync(dir)) return []
    const items: T[] = []
    for (const file of fs.readdirSync(dir).filter(f => f.endsWith('.json'))) {
      // a sealed item that cannot be opened is an error: skipping it would delete it on the next save
      const text = readSealedText(path.join(dir, file), this.codec, path.basename(dir) + '/' + file)
      try {
        items.push(JSON.parse(text) as T)
      } catch {
        // an unreadable plain item is skipped, never deleted
      }
    }
    return items.sort((a, b) => (a.order ?? 0) - (b.order ?? 0))
  }

  /** Writes every item (with its position) and removes the files of items that are gone. */
  save(items: T[]): void {
    const dir = this.dir()
    fs.mkdirSync(dir, { recursive: true })
    const keep = new Set(items.map(item => item.id + '.json'))
    for (const file of fs.readdirSync(dir))
      if (file.endsWith('.json') && !keep.has(file)) fs.rmSync(path.join(dir, file))
    items.forEach((item, order) =>
      fs.writeFileSync(
        path.join(dir, item.id + '.json'),
        sealText(JSON.stringify({ ...item, order }, null, 2), this.codec, path.basename(dir) + '/' + item.id + '.json'),
        { mode: 0o600 },
      ),
    )
  }
}

/** A whole list in one JSON file; an unreadable file reads as an empty list. */
export class JsonFile<T> {
  constructor(
    private readonly file: () => string,
    private readonly codec?: CodecSource,
  ) {}

  read(fallback: T): T {
    const file = this.file()
    // a sealed file that cannot be opened errors: the fallback would overwrite it on the next save
    const text = fs.existsSync(file) ? readSealedText(file, this.codec, path.basename(file)) : undefined
    try {
      return text === undefined ? fallback : (JSON.parse(text) as T)
    } catch {
      return fallback
    }
  }

  write(value: T, mode?: number): void {
    const file = this.file()
    fs.writeFileSync(
      file,
      sealText(JSON.stringify(value, null, 2), this.codec, path.basename(file)),
      mode === undefined ? undefined : { mode },
    )
  }
}
