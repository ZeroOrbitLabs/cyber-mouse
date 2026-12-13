// The user's configuration: servers, groups, quick actions and saved paths, kept in the configuration folder
// (userData, or a folder chosen in the settings, possibly shared through a cloud drive).
import fs from 'node:fs'
import path from 'node:path'
import type { Group, QuickAction, SavedPath, StoredServer } from '@shared/servers/types'
import * as configTransfer from '../features/config-transfer/config-transfer'
import * as persistentList from './persistent-list'
import { ItemFolder, JsonFile, type CodecSource } from './json-store'

export interface ConfigLocation {
  /** the configuration folder now */
  root(): string
  /** userData: where the servers were kept before the per-item folders */
  userData: string
  /** a custom folder is set: no migration from userData */
  isCustom(): boolean
  /** fails when the custom folder is not reachable */
  check(): void
  /** sealing for the local configuration; a shared custom folder stays plain so other machines can read it */
  codec?: CodecSource
}

export class ConfigState {
  servers: StoredServer[] = []
  actions: QuickAction[] = []
  groups: Group[] = []
  savedPaths: SavedPath[] = []
  /** the saved paths could not be read: saving them would lose them */
  pathsLoadError: Error | null = null
  /** the configuration could not be read (e.g. sealed under another keychain): saving would destroy it */
  loadError: Error | null = null

  private readonly serverFolder: ItemFolder<StoredServer>
  private readonly actionFolder: ItemFolder<QuickAction>
  private readonly groupFile: JsonFile<Group[]>

  constructor(private readonly location: ConfigLocation) {
    this.serverFolder = new ItemFolder(() => path.join(location.root(), 'servers'), location.codec)
    this.actionFolder = new ItemFolder(() => path.join(location.root(), 'actions'), location.codec)
    this.groupFile = new JsonFile(() => path.join(location.root(), 'groups.json'), location.codec)
  }

  private get pathsFile(): string {
    return path.join(this.location.root(), 'paths.json')
  }

  /** Reads everything from the configuration folder (at launch, and when the folder changes). */
  loadAll(): void {
    try {
      const servers = this.readServers()
      const actions = this.actionFolder.load()
      const groups = this.groupFile.read([])
      this.servers = servers
      this.actions = actions
      this.groups = groups
      this.loadError = null
    } catch (error) {
      this.loadError = error as Error
      console.error('Cannot read configuration:', error)
      return
    }
    this.loadPaths()
    this.reseal()
  }

  /** One pass after a successful load: legacy plaintext files become sealed, plaintext leftovers go. */
  private reseal(): void {
    if (!this.location.codec?.()) return
    try {
      this.persistServers()
      this.persistActions()
      this.persistGroups()
      if (!this.pathsLoadError) this.persistPaths()
      fs.rmSync(path.join(this.location.userData, 'servers.json.migrated'), { force: true })
    } catch (error) {
      console.warn('Configuration could not be sealed:', (error as Error).message)
    }
  }

  private readServers(): StoredServer[] {
    const legacy = path.join(this.location.userData, 'servers.json')
    if (!this.location.isCustom() && fs.existsSync(legacy)) {
      const servers = JSON.parse(fs.readFileSync(legacy, 'utf8')) as StoredServer[]
      this.servers = servers
      this.persistServers()
      fs.renameSync(legacy, legacy + '.migrated')
      return servers
    }
    return this.serverFolder.load()
  }

  private loadPaths(): void {
    try {
      const stored = persistentList.readList(this.pathsFile, this.location.codec) as SavedPath[]
      this.savedPaths = configTransfer.linkPaths(stored, this.servers) as SavedPath[]
      this.pathsLoadError = null
      if (JSON.stringify(stored) !== JSON.stringify(this.savedPaths)) this.tryPersistPaths()
    } catch (error) {
      this.savedPaths = []
      this.pathsLoadError = error as Error
      console.error('Cannot read saved paths:', error)
    }
  }

  private tryPersistPaths(): void {
    try {
      this.persistPaths()
    } catch (error) {
      console.warn('Saved-path metadata could not be persisted:', (error as Error).message)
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
    persistentList.writeList(this.pathsFile, this.savedPaths, this.location.codec)
  }

  assertPathsReadable(): void {
    if (this.pathsLoadError) throw this.pathsLoadError
  }

  /** Saves the four lists; when one fails, the previous configuration is written back. */
  replaceAll(next: Pick<ConfigState, 'servers' | 'actions' | 'groups' | 'savedPaths'>): void {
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
