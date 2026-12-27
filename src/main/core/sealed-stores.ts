// Which stores have completed their one-time plaintext -> sealed migration.
// The registry lives in userData (this machine only), never in the possibly
// shared configuration folder: someone with write access to that folder must
// not be able to re-enable plaintext injection by deleting a marker there.
// Once a store is marked migrated, plaintext files for it are refused.
import fs from 'node:fs'
import path from 'node:path'
import { writeFileAtomicSync } from './atomic-file'

export type SealedStoreName =
  'servers' | 'actions' | 'groups' | 'paths' | 'db-logins' | 'log-favorites' | 'sync-pairs' | 'sync-snapshots'

export class SealedStoreRegistry {
  private migrated: Set<string> | null = null
  /** the registry file exists but cannot be read: fail closed (no plaintext) */
  private corrupt = false

  constructor(private readonly userData: string) {}

  private get file(): string {
    return path.join(this.userData, 'sealed-stores.json')
  }

  private load(): Set<string> {
    if (this.migrated) return this.migrated
    try {
      const parsed: unknown = JSON.parse(fs.readFileSync(this.file, 'utf8'))
      const stores = (parsed as { stores?: unknown })?.stores
      if (!Array.isArray(stores) || !stores.every(s => typeof s === 'string')) throw new Error('bad registry')
      this.migrated = new Set(stores)
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') this.migrated = new Set()
      else {
        this.corrupt = true
        this.migrated = new Set()
        console.error('Sealed-store registry is unreadable; plaintext configuration will be refused:', error)
      }
    }
    return this.migrated
  }

  /** Plaintext is accepted only before this store's one-time migration. */
  allowsPlaintext(store: SealedStoreName): boolean {
    const migrated = this.load()
    return !this.corrupt && !migrated.has(store)
  }

  isMigrated(store: SealedStoreName): boolean {
    const migrated = this.load()
    return this.corrupt || migrated.has(store)
  }

  /** Records a completed migration. Memory updates only after the write lands. */
  markMigrated(store: SealedStoreName): void {
    const stores = this.load()
    if (stores.has(store) && !this.corrupt) return
    const next = new Set(stores)
    next.add(store)
    if (this.corrupt) {
      // preserve the unreadable registry (copy, never rename-away: a crash
      // must not leave no registry, which would reopen plaintext), and fail
      // closed by marking every known store migrated
      const all: SealedStoreName[] = [
        'servers',
        'actions',
        'groups',
        'paths',
        'db-logins',
        'log-favorites',
        'sync-pairs',
        'sync-snapshots',
      ]
      for (const name of all) next.add(name)
      try {
        fs.copyFileSync(this.file, `${this.file}.corrupt-${Date.now()}`)
      } catch {
        /* the atomic write below still replaces it; bytes may be lost only here */
      }
    }
    writeFileAtomicSync(this.file, JSON.stringify({ version: 1, stores: [...next].sort() }, null, 2))
    this.migrated = next
    this.corrupt = false
  }
}
