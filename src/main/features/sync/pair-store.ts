// The saved synchronized folder pairs (one JSON file) and the snapshot of each pair's last synchronization
// (one file per pair, sync.ts says what it holds). Both are sealed with the
// configuration codec (pairs can hold a security-scoped bookmark) and written
// atomically; a corrupt file is an error and is preserved, never read as
// empty — an empty snapshot could turn the next sync into mass deletions.
import fs from 'node:fs'
import path from 'node:path'
import { writeFileAtomicSync } from '../../core/atomic-file'
import { isItemId, readSealedTextInfo, sealText, type CodecSource } from '../../core/json-store'
import type { SealedStoreRegistry } from '../../core/sealed-stores'
import { DEFAULT_EXCLUDES, type Snapshot } from './sync'

/** a pair as it is saved; id null: a one-off comparison (the two panes of a tab) */
export interface SyncPair {
  id: string | null
  serverId: string
  local: string
  remote: string
  deleteRemote: boolean
  excludes: string
  watch: boolean
  /** sandboxed build: the security-scoped bookmark of the local folder */
  bookmark?: string
  lastSync?: number
  created: number
}

/** what a pair is made from (saved data, the window's form) */
export interface PairInput {
  id?: string | null
  serverId?: unknown
  local?: unknown
  remote?: unknown
  deleteRemote?: unknown
  excludes?: unknown
  watch?: unknown
  bookmark?: string
  lastSync?: number
  created?: number
}

export function cleanPair(p: PairInput): SyncPair {
  return {
    ...{ id: p.id ?? null, serverId: String(p.serverId), local: String(p.local), remote: String(p.remote || '/') },
    deleteRemote: !!p.deleteRemote,
    excludes: p.excludes == null ? DEFAULT_EXCLUDES : String(p.excludes),
    watch: !!p.watch,
    ...(p.bookmark ? { bookmark: p.bookmark } : {}),
    ...(p.lastSync ? { lastSync: p.lastSync } : {}),
    created: p.created || Date.now(),
  }
}

const isSaved = (p: PairInput | null): p is PairInput => !!(p?.id && p.local && p.serverId)

export interface SyncStoreDeps {
  codec?: CodecSource
  registry?: SealedStoreRegistry
}

export class SyncStore {
  constructor(
    private readonly file: string,
    private readonly dir: string,
    private readonly deps: SyncStoreDeps = {},
  ) {}

  load(): SyncPair[] {
    if (!fs.existsSync(this.file)) return []
    const { text, sealed } = readSealedTextInfo(
      this.file,
      this.deps.codec,
      'sync-pairs.json',
      this.deps.registry?.allowsPlaintext('sync-pairs') ?? false,
    )
    let saved: unknown
    try {
      saved = JSON.parse(text)
    } catch {
      throw new Error(`Sync pairs file is corrupt and was preserved untouched: ${this.file}`)
    }
    if (!Array.isArray(saved)) throw new Error(`Sync pairs file has an invalid shape: ${this.file}`)
    const pairs = (saved as (PairInput | null)[]).filter(isSaved).map(cleanPair)
    if (!sealed && this.deps.codec?.()) {
      this.persist(pairs)
      this.deps.registry?.markMigrated('sync-pairs')
    }
    return pairs
  }

  persist(pairs: SyncPair[]): void {
    writeFileAtomicSync(this.file, sealText(JSON.stringify(pairs, null, 1), this.deps.codec, 'sync-pairs.json'))
    if (this.deps.codec?.()) this.deps.registry?.markMigrated('sync-pairs')
  }

  snapFile(id: string): string {
    if (!isItemId(id)) throw new Error('Invalid sync pair id')
    return path.join(this.dir, id + '.json')
  }

  snapshot(id: string): Snapshot {
    const file = this.snapFile(id)
    if (!fs.existsSync(file)) return {}
    const { text, sealed } = readSealedTextInfo(
      file,
      this.deps.codec,
      'sync/' + id + '.json',
      this.deps.registry?.allowsPlaintext('sync-snapshots') ?? false,
    )
    let parsed: unknown
    try {
      parsed = JSON.parse(text)
    } catch {
      throw new Error(`Sync snapshot is corrupt and was preserved untouched: ${file}`)
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed))
      throw new Error(`Sync snapshot has an invalid shape: ${file}`)
    if (!sealed && this.deps.codec?.()) {
      this.saveSnapshot(id, parsed as Snapshot)
      this.deps.registry?.markMigrated('sync-snapshots')
    }
    return parsed as Snapshot
  }

  saveSnapshot(id: string, snap: Snapshot): void {
    writeFileAtomicSync(this.snapFile(id), sealText(JSON.stringify(snap), this.deps.codec, 'sync/' + id + '.json'))
    if (this.deps.codec?.()) this.deps.registry?.markMigrated('sync-snapshots')
  }

  forget(id: string): void {
    fs.rmSync(this.snapFile(id), { force: true })
  }
}
