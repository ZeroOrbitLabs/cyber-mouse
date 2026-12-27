// Logins typed in the database panel, kept per server and instance in the
// configuration folder. The file is sealed with the configuration codec and
// written atomically; passwords are additionally encrypted like the server
// passwords, bound to their server+instance context. A corrupt file is an
// error (preserved untouched), never an empty set the next save would cement.
import fs from 'node:fs'
import path from 'node:path'
import type { DbLogin } from '@shared/ops/types'
import { writeFileAtomicSync } from '../../core/atomic-file'
import { readSealedTextInfo, sealText, type CodecSource } from '../../core/json-store'
import { decryptOrEmpty, encryptSecret, migrateSecret, secretContext } from '../../core/secrets'
import type { SealedStoreRegistry } from '../../core/sealed-stores'

interface SavedLogin {
  user: string
  database?: string
  pass?: string
}

type LoginFile = Record<string, Record<string, SavedLogin>>

const MAX_FIELD = 128
const MAX_INSTANCE_ID = 200
const MAX_SERVERS = 5000
const MAX_INSTANCES = 200

export interface ResolvedLogin {
  user: string
  database: string
  pass: string
}

export interface DbLoginDeps {
  codec?: CodecSource
  registry?: SealedStoreRegistry
  /** custom/shared config folder: plaintext migration window never opens */
  isCustom?: () => boolean
  /** trial load (folder change validation): never write migration reseals */
  trial?: boolean
}

function checkLoginIds(serverId: unknown, instanceId: unknown): void {
  if (typeof serverId !== 'string' || !serverId || serverId.length > MAX_INSTANCE_ID) throw new Error('invalid server')
  if (typeof instanceId !== 'string' || instanceId.length > MAX_INSTANCE_ID) throw new Error('invalid instance')
}

const invalidLoginField = (value: string, required: boolean): boolean =>
  (required && !value) || value.length > MAX_FIELD || /[\0\r\n]/.test(value)

export class DbLogins {
  constructor(
    private readonly root: () => string,
    private readonly keychainMessage: () => string,
    private readonly deps: DbLoginDeps = {},
  ) {}

  private get file(): string {
    return path.join(this.root(), 'db-logins.json')
  }

  private read(): LoginFile {
    if (!fs.existsSync(this.file)) return {}
    const { text, sealed } = readSealedTextInfo(
      this.file,
      this.deps.codec,
      'db-logins.json',
      (!this.deps.isCustom?.() && this.deps.registry?.allowsPlaintext('db-logins')) ?? false,
    )
    let parsed: unknown
    try {
      parsed = JSON.parse(text)
    } catch {
      throw new Error(`Database logins file is corrupt and was preserved untouched: ${this.file}`)
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed))
      throw new Error(`Database logins file has an invalid shape and was preserved untouched: ${this.file}`)
    const all = parsed as LoginFile
    this.migrateOnRead(all, sealed)
    return all
  }

  private migrateOnRead(all: LoginFile, sealed: boolean): void {
    if (this.deps.trial) {
      this.migrateBlobs(all)
      return
    }
    if (!sealed && this.deps.codec?.()) {
      // one-time migration: reseal now, then plaintext is refused
      this.migrateBlobs(all)
      this.write(all)
      this.deps.registry?.markMigrated('db-logins')
      return
    }
    if (this.migrateBlobs(all)) {
      try {
        this.write(all)
      } catch (error) {
        console.warn('Database login migration could not be persisted:', (error as Error).message)
      }
    }
  }

  /** Legacy password blobs become context-bound on disk. Returns changed. */
  private migrateBlobs(all: LoginFile): boolean {
    let changed = false
    for (const [serverId, instances] of Object.entries(all)) {
      if (!instances || typeof instances !== 'object') continue
      for (const [instanceId, saved] of Object.entries(instances)) {
        if (!saved?.pass) continue
        const migrated = migrateSecret(saved.pass, secretContext.dbLogin(serverId, instanceId))
        if (migrated !== saved.pass) {
          saved.pass = migrated
          changed = true
        }
      }
    }
    return changed
  }

  private write(all: LoginFile): void {
    writeFileAtomicSync(this.file, sealText(JSON.stringify(all, null, 2), this.deps.codec, 'db-logins.json'))
  }

  get(serverId: string, instanceId: string): ResolvedLogin | null {
    const saved = this.read()[serverId]?.[instanceId]
    if (!saved) return null
    return {
      user: saved.user,
      database: saved.database || '',
      pass: decryptOrEmpty(saved.pass, secretContext.dbLogin(serverId, instanceId)),
    }
  }

  /** Every saved login with its password decrypted (encrypted-backup export). Throws on unreadable secrets. */
  exportAll(): Array<{ serverId: string; instanceId: string; user: string; database: string; pass: string }> {
    const out: Array<{ serverId: string; instanceId: string; user: string; database: string; pass: string }> = []
    for (const [serverId, instances] of Object.entries(this.read())) {
      for (const [instanceId, saved] of Object.entries(instances ?? {})) {
        const pass = saved.pass ? decryptOrEmpty(saved.pass, secretContext.dbLogin(serverId, instanceId)) : ''
        if (saved.pass && !pass) throw new Error('A saved database password cannot be decrypted for backup')
        out.push({ serverId, instanceId, user: saved.user, database: saved.database || '', pass })
      }
    }
    return out
  }

  /** Saves a login (null forgets it); keepPass keeps the saved password of the same user. */
  set(serverId: string, instanceId: unknown, login: DbLogin | null): void {
    checkLoginIds(serverId, instanceId)
    const id = instanceId as string
    const all = this.read()
    if (Object.keys(all).length > MAX_SERVERS) throw new Error('too many saved database logins')
    const mine = new Map(Object.entries(all[serverId] ?? {}))
    if (login) {
      if (!mine.has(id) && mine.size >= MAX_INSTANCES) throw new Error('too many saved database logins')
      mine.set(id, this.entry(serverId, id, login, mine.get(id)))
    } else mine.delete(id)
    const servers = new Map(Object.entries(all))
    if (mine.size) servers.set(serverId, Object.fromEntries(mine))
    else servers.delete(serverId)
    this.write(Object.fromEntries(servers))
    if (this.deps.codec?.()) this.deps.registry?.markMigrated('db-logins')
  }

  /** Removes every login of a deleted server. */
  removeServer(serverId: string): void {
    const all = this.read()
    if (!(serverId in all)) return
    Reflect.deleteProperty(all, serverId)
    this.write(all)
  }

  private entry(serverId: string, instanceId: string, login: DbLogin, previous: SavedLogin | undefined): SavedLogin {
    const user = String(login.user || '').trim()
    const database = String(login.database || '').trim()
    if (invalidLoginField(user, true) || invalidLoginField(database, false)) throw new Error('invalid login')
    let pass = ''
    if (login.pass) {
      if (String(login.pass).length > 4096) throw new Error('invalid login')
      pass = encryptSecret(String(login.pass), this.keychainMessage(), secretContext.dbLogin(serverId, instanceId))
    } else if (login.keepPass && previous?.user === user) {
      // keep the password, but migrate a legacy blob to the bound format
      pass = migrateSecret(previous.pass, secretContext.dbLogin(serverId, instanceId)) ?? ''
    }
    return { user, database, pass }
  }
}
