// The user's configuration: servers, groups, quick actions and saved paths, kept in the configuration folder
// (userData, or a folder chosen in the settings, possibly shared through a cloud drive).
//
// Rules enforced here:
// - plaintext is accepted only during each store's one-time migration
//   (registry in userData, see sealed-stores.ts); afterwards a plaintext
//   file in the folder is refused, so folder writers cannot inject records;
// - reseal writes only stores that actually need it (plaintext seen, legacy
//   id remapped, legacy secret blob migrated) — a normal launch rewrites
//   nothing, so a crash at launch cannot destroy the configuration;
// - a legacy servers.json never overrides an existing servers/ folder, and
//   plaintext leftovers are removed only after a successful persist;
// - corrupt files are preserved and block saving (loadError); the recovery
//   path is replaceAll (encrypted-backup import), which quarantines the
//   unreadable configuration before writing the restored one.
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import type { Group, QuickAction, SavedPath, StoredServer } from '@shared/servers/types'
import * as configTransfer from '../features/config-transfer/config-transfer'
import { fsyncDirectory, quarantineFile } from './atomic-file'
import { ItemFolder, JsonFile, isItemId, type CodecSource } from './json-store'
import * as persistentList from './persistent-list'
import { decryptSecret, encryptSecret, migrateSecret, secretContext } from './secrets'
import { SealedStoreRegistry } from './sealed-stores'

export interface ConfigLocation {
  /** the configuration folder now */
  root(): string
  /** userData: where the servers were kept before the per-item folders */
  userData: string
  /** a custom folder is set: no migration from userData */
  isCustom(): boolean
  /** fails when the custom folder is not reachable */
  check(): void
  /** sealing for the configuration, local or custom/shared folder alike */
  codec?: CodecSource
  /** one-time plaintext migration registry (defaults to userData) */
  registry?: SealedStoreRegistry
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  !!value && typeof value === 'object' && !Array.isArray(value)

export class ConfigState {
  servers: StoredServer[] = []
  actions: QuickAction[] = []
  groups: Group[] = []
  savedPaths: SavedPath[] = []
  /** the saved paths could not be read: saving them would lose them */
  pathsLoadError: Error | null = null
  /** the configuration could not be read (e.g. sealed under another keychain): saving would destroy it */
  loadError: Error | null = null
  /** legacy ids remapped to UUIDs on the last load (old -> new), for settings/sync fix-ups */
  readonly remappedIds = new Map<string, string>()

  private readonly serverFolder: ItemFolder<StoredServer>
  private readonly actionFolder: ItemFolder<QuickAction>
  private readonly groupFile: JsonFile<Group[]>
  readonly registry: SealedStoreRegistry
  private pathsPlaintext = false
  private legacyServersPendingCleanup = false

  constructor(private readonly location: ConfigLocation) {
    this.registry = location.registry ?? new SealedStoreRegistry(location.userData)
    // Plaintext migration is a local-userData event only: a custom (possibly
    // shared) folder never gets a plaintext window, even on a new machine
    // whose registry is empty — that window is exactly the injection vector.
    const allow = (store: 'servers' | 'actions' | 'groups') => () =>
      !location.isCustom() && this.registry.allowsPlaintext(store)
    this.serverFolder = new ItemFolder(() => path.join(location.root(), 'servers'), location.codec, {
      allowPlaintext: allow('servers'),
    })
    this.actionFolder = new ItemFolder(() => path.join(location.root(), 'actions'), location.codec, {
      allowPlaintext: allow('actions'),
    })
    this.groupFile = new JsonFile(() => path.join(location.root(), 'groups.json'), location.codec, {
      allowPlaintext: allow('groups'),
    })
  }

  private get pathsFile(): string {
    return path.join(this.location.root(), 'paths.json')
  }

  private pathsOptions() {
    return { allowPlaintext: () => !this.location.isCustom() && this.registry.allowsPlaintext('paths') }
  }

  /**
   * Reads everything from the configuration folder (at launch, and when the
   * folder changes). With `trial: true` nothing is written (folder-change
   * validation): the caller checks loadError/pathsLoadError and discards it.
   */
  loadAll(options: { trial?: boolean } = {}): void {
    this.remappedIds.clear()
    try {
      const servers = this.readServers(options.trial === true)
      const actions = this.actionFolder.load()
      const groups = this.groupFile.read([])
      if (
        !Array.isArray(groups) ||
        groups.some(g => !isRecord(g) || typeof g.id !== 'string' || typeof g.name !== 'string')
      )
        throw new Error('Configuration file groups.json has an invalid shape and was preserved untouched')
      this.servers = servers
      this.actions = actions
      this.groups = groups
      this.loadError = null
      this.applyIdRemaps()
    } catch (error) {
      this.loadError = error as Error
      console.error('Cannot read configuration:', error)
      return
    }
    this.loadPaths()
    if (!options.trial) this.reseal()
  }

  /** Legacy non-UUID ids were remapped during load; fix every reference. */
  private applyIdRemaps(): void {
    for (const [oldId, newId] of this.serverFolder.remappedIds) this.remappedIds.set(oldId, newId)
    for (const [oldId, newId] of this.actionFolder.remappedIds) this.remappedIds.set(oldId, newId)
    // groups live in one file: remap non-UUID group ids here
    for (const group of this.groups) {
      if (!isItemId(group.id)) {
        const fresh = crypto.randomUUID()
        this.remappedIds.set(group.id, fresh)
        group.id = fresh
        this.groupFile.plaintextSeen = true
      }
    }
    if (!this.remappedIds.size) return
    const map = (id: string | undefined) => (id ? (this.remappedIds.get(id) ?? id) : id)
    for (const server of this.servers) if (server.group) server.group = map(server.group)
    for (const action of this.actions) if (action.serverId) action.serverId = map(action.serverId)
  }

  /**
   * One pass after a successful load: only stores that need it are written
   * (plaintext migration, id remap, legacy secret blobs). Each store is
   * marked migrated after its own successful persist.
   */
  private reseal(): void {
    if (!this.location.codec?.()) return
    const jobs: Array<[string, boolean, () => void]> = [
      ['servers', this.migrateServerSecrets() || this.serverFolder.plaintextSeen, () => this.persistServers()],
      ['actions', this.actionFolder.plaintextSeen, () => this.persistActions()],
      ['groups', this.groupFile.plaintextSeen, () => this.persistGroups()],
    ]
    for (const [store, needed, persist] of jobs) {
      try {
        if (needed) persist()
        this.registry.markMigrated(store as 'servers' | 'actions' | 'groups')
      } catch (error) {
        console.warn(`Configuration store ${store} could not be sealed:`, (error as Error).message)
      }
    }
    this.resealPaths()
    this.cleanupLegacyServers()
  }

  private resealPaths(): void {
    if (this.pathsLoadError) return
    try {
      if (this.pathsPlaintext) this.persistPaths()
      this.registry.markMigrated('paths')
    } catch (error) {
      console.warn('Saved paths could not be sealed:', (error as Error).message)
    }
  }

  private cleanupLegacyServers(): void {
    if (!this.legacyServersPendingCleanup) return
    // the folder configuration won (or legacy was migrated and persisted):
    // the plaintext leftover must not linger
    this.legacyServersPendingCleanup = false
    for (const name of ['servers.json', 'servers.json.migrated']) {
      try {
        fs.rmSync(path.join(this.location.userData, name), { force: true })
      } catch (error) {
        console.warn(`Plaintext leftover ${name} could not be removed:`, (error as Error).message)
      }
    }
    fsyncDirectory(this.location.userData)
  }

  /** Legacy/Keychain/cm1/cm2 secret blobs become context-bound cm3 on disk. */
  private migrateServerSecrets(): boolean {
    let changed = false
    for (const server of this.servers) {
      const fields = [
        ['pass', secretContext.serverPass(server.id)],
        ['proxyPass', secretContext.serverProxyPass(server.id)],
        ['token', secretContext.serverToken(server.id)],
      ] as const
      for (const [field, context] of fields) {
        const migrated = this.migrateOneSecret(server[field], server.id, context)
        if (migrated !== undefined && migrated !== server[field]) {
          server[field] = migrated
          changed = true
        }
      }
    }
    return changed
  }

  private migrateOneSecret(before: string | undefined, serverId: string, context: string): string | undefined {
    if (!before) return before
    const oldId = [...this.remappedIds.entries()].find(([, fresh]) => fresh === serverId)?.[0]
    if (oldId && before.startsWith('cm3:')) {
      // bound under the pre-remap id: rebind to the new context
      try {
        const plain = decryptSecret(before, context.replace(serverId, oldId))
        return plain === undefined ? before : encryptSecret(plain, 'keychain_unavailable', context)
      } catch {
        return before
      }
    }
    return migrateSecret(before, context)
  }

  private readServers(trial: boolean): StoredServer[] {
    const folderServers = this.serverFolder.load()
    const legacy = path.join(this.location.userData, 'servers.json')
    const legacyExists = !this.location.isCustom() && fs.existsSync(legacy)
    if (folderServers.length > 0) {
      // an existing folder configuration always wins over a legacy file
      if (legacyExists || fs.existsSync(legacy + '.migrated')) this.legacyServersPendingCleanup = !trial
      return folderServers
    }
    if (!legacyExists) {
      if (!this.location.isCustom() && fs.existsSync(legacy + '.migrated')) this.legacyServersPendingCleanup = !trial
      return folderServers
    }
    // one-time migration from the legacy single file
    if (!this.registry.allowsPlaintext('servers'))
      throw new Error(
        'Refusing legacy plaintext servers.json: this store was already migrated to sealed storage. ' +
          'Restore an encrypted backup instead.',
      )
    const servers = this.parseLegacyServers(legacy)
    this.serverFolder.plaintextSeen = true
    this.legacyServersPendingCleanup = !trial
    return servers
  }

  private parseLegacyServers(legacy: string): StoredServer[] {
    const parsed: unknown = JSON.parse(fs.readFileSync(legacy, 'utf8'))
    if (!Array.isArray(parsed) || parsed.some(s => !isRecord(s) || typeof s.id !== 'string'))
      throw new Error('Legacy servers.json is corrupt and was preserved untouched')
    const servers = parsed as StoredServer[]
    for (const server of servers) {
      if (!isItemId(server.id)) {
        const fresh = crypto.randomUUID()
        this.remappedIds.set(server.id, fresh)
        server.id = fresh
      }
    }
    return servers
  }

  private loadPaths(): void {
    try {
      const { items, plaintext } = persistentList.readListInfo(this.pathsFile, this.location.codec, this.pathsOptions())
      this.pathsPlaintext = plaintext
      const stored = items as SavedPath[]
      for (const entry of stored) {
        if (entry.serverId && this.remappedIds.has(entry.serverId))
          entry.serverId = this.remappedIds.get(entry.serverId)
        if (!isItemId(entry.id)) {
          const fresh = crypto.randomUUID()
          this.remappedIds.set(entry.id, fresh)
          entry.id = fresh
          this.pathsPlaintext = true
        }
      }
      this.savedPaths = configTransfer.linkPaths(stored, this.servers) as SavedPath[]
      this.pathsLoadError = null
      if (JSON.stringify(stored) !== JSON.stringify(this.savedPaths)) this.pathsPlaintext = true
    } catch (error) {
      this.savedPaths = []
      this.pathsLoadError = error as Error
      console.error('Cannot read saved paths:', error)
    }
  }

  persistServers(): void {
    if (this.loadError) throw this.loadError
    this.location.check()
    this.serverFolder.save(this.servers)
  }

  persistActions(): void {
    if (this.loadError) throw this.loadError
    this.location.check()
    this.actionFolder.save(this.actions)
  }

  persistGroups(): void {
    if (this.loadError) throw this.loadError
    this.location.check()
    this.groupFile.write(this.groups)
  }

  persistPaths(): void {
    if (this.loadError) throw this.loadError
    this.location.check()
    this.assertPathsReadable()
    persistentList.writeList(this.pathsFile, this.savedPaths, this.location.codec, this.pathsOptions())
    this.pathsPlaintext = false
  }

  assertPathsReadable(): void {
    if (this.pathsLoadError) throw this.pathsLoadError
  }

  /**
   * Replaces one list and persists it; on failure the previous list is
   * restored in memory and written back best-effort. Callers mutate a copy,
   * never the live list, so a failed save cannot leave half-edited state.
   */
  replaceList<K extends 'servers' | 'actions' | 'groups' | 'savedPaths'>(kind: K, next: ConfigState[K]): void {
    const before = this[kind]
    const persist = {
      servers: () => this.persistServers(),
      actions: () => this.persistActions(),
      groups: () => this.persistGroups(),
      savedPaths: () => this.persistPaths(),
    }[kind]
    ;(this as Record<string, unknown>)[kind] = next
    try {
      persist()
    } catch (error) {
      ;(this as Record<string, unknown>)[kind] = before
      try {
        persist()
      } catch (rollback) {
        console.error('Configuration rollback failed:', rollback)
      }
      throw error
    }
  }

  /**
   * Saves the four lists; when one fails, the previous configuration is
   * written back. When the current configuration could not be read at all
   * (loadError — the encrypted-backup recovery path), the unreadable files
   * are quarantined first, never deleted, then the restored lists written.
   */
  replaceAll(next: Pick<ConfigState, 'servers' | 'actions' | 'groups' | 'savedPaths'>): void {
    if (this.loadError || this.pathsLoadError) {
      const quarantined = this.quarantineUnreadable()
      console.error('Unreadable configuration quarantined before restore:', quarantined.join(', '))
      this.loadError = null
      this.pathsLoadError = null
    }
    const before = this.snapshot()
    try {
      Object.assign(this, next)
      this.persistEverything()
    } catch (error) {
      Object.assign(this, before)
      try {
        this.persistEverything()
      } catch (rollback) {
        console.error('Configuration rollback failed:', rollback)
      }
      throw error
    }
  }

  private quarantineUnreadable(): string[] {
    const root = this.location.root()
    const moved: string[] = []
    for (const name of ['servers', 'actions', 'groups.json', 'paths.json', 'paths.json.bak']) {
      const target = path.join(root, name)
      if (!fs.existsSync(target)) continue
      try {
        moved.push(quarantineFile(target))
      } catch (error) {
        console.error(`Could not quarantine ${target}:`, error)
      }
    }
    return moved
  }

  snapshot() {
    return { servers: this.servers, actions: this.actions, groups: this.groups, savedPaths: this.savedPaths }
  }

  private persistEverything(): void {
    this.persistServers()
    this.persistActions()
    this.persistGroups()
    this.persistPaths()
  }

  groupByName(name: string): Group | undefined {
    return this.groups.find(group => group.name.toLowerCase() === name.toLowerCase())
  }
}
