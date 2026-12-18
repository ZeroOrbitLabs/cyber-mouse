// Saving a server from the form: validation, storage fields, credentials (encrypted), duplication.
import crypto from 'node:crypto'
import type { PublicServer, ServerDraft, StoredServer } from '@shared/servers/types'
import { fixSwappedAddress } from '../../../shared/servers/address'
import {
  isRemovedType,
  REMOVED_TYPE_MESSAGE,
  storageFields,
  type StorageFields,
} from '../../../shared/servers/server-type'
import type { AppContext } from '../../core/app-context'
import { encryptSecret } from '../../core/secrets'
import * as localSshKeys from '../keys/local-ssh-keys'
import * as serverOptionsModule from './server-options'

/** The form being saved: the server it edits (prev) and the one it duplicates (source). */
interface SavedForm {
  draft: ServerDraft
  prev: StoredServer | undefined
  source: StoredServer | undefined
  storage: StorageFields | null
}

function checkPort(draft: ServerDraft): void {
  const port = Number(draft.port ?? 22)
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw Error('invalid_server')
}

export class ServerEditor {
  constructor(private readonly ctx: AppContext) {}

  private get servers(): StoredServer[] {
    return this.ctx.config.servers
  }

  async save(draft: ServerDraft): Promise<PublicServer[]> {
    const { extension } = this.ctx
    const prev = this.servers.find(s => s.id === (draft.id || draft.copyFrom))
    // a saved server of a removed cloud type is kept as it is: it cannot be edited or duplicated
    if (isRemovedType(draft.type) || isRemovedType(prev?.type)) throw new Error(REMOVED_TYPE_MESSAGE)
    if (extension.handlesServerData(draft)) return extension.saveServer(draft)
    if (draft.authMode !== undefined && !['password', 'key'].includes(draft.authMode)) throw Error('invalid_auth_mode')
    if (draft.key) localSshKeys.readPrivateKey(draft.key)
    const options = serverOptionsModule.serverOptions(draft, prev)
    const networkAccess = await extension.validateServer?.(draft)
    const storage = storageFields(draft)
    const server = this.fill(draft, storage, options)
    if (networkAccess !== undefined) server.networkAccess = networkAccess
    const source = draft.copyFrom ? this.servers.find(s => s.id === draft.copyFrom) : undefined
    this.applyCredentials(server, { draft, prev, source, storage })
    this.ctx.config.persistServers()
    return this.ctx.servers.list()
  }

  /** The address and the login the form must give. */
  private identity(draft: ServerDraft, storage: StorageFields | null): { host: string; user: string | undefined } {
    const { host, user } = storage
      ? { host: storage.host, user: draft.user?.trim() }
      : fixSwappedAddress(draft.host ?? '', draft.user)
    if (!host || (!user && storage?.type !== 'smb'))
      throw new Error(this.ctx.t(storage ? 'err.url_user_required' : 'err.host_user_required'))
    if (!storage) checkPort(draft)
    return { host, user }
  }

  /** The saved server being edited, or a new one. */
  private serverFor(id: string | undefined): StoredServer {
    const existing = this.servers.find(s => s.id === id)
    if (existing) return existing
    const server: StoredServer = { id: crypto.randomUUID(), name: '', host: '', port: 22 }
    this.servers.push(server)
    return server
  }

  /** The identity and connection fields of the saved server (a new one gets an id). */
  private fill(draft: ServerDraft, storage: StorageFields | null, options: object): StoredServer {
    const name = draft.name?.trim()
    const { host, user } = this.identity(draft, storage)
    const server = this.serverFor(draft.id)
    Object.assign(
      server,
      options,
      { name: name || host, host, port: +(draft.port ?? 0) || 22, user, fp: undefined },
      storage,
    )
    if ('group' in draft) this.applyGroup(server, draft.group)
    return server
  }

  private applyGroup(server: StoredServer, group: string | undefined): void {
    if (group && this.ctx.config.groups.some(g => g.id === group)) server.group = group
    else delete server.group
  }

  private applyCredentials(server: StoredServer, form: SavedForm): void {
    const { draft } = form
    this.applyAuthMode(server, draft)
    const { source } = form
    if (source && !draft.pass) {
      if (draft.authMode !== 'key') server.pass = source.pass
      if (draft.authMode !== 'password' && !draft.key) server.key = source.key
    }
    this.applyProxyPassword(server, form)
    if (draft.pass && draft.authMode !== 'key') server.pass = this.encrypt(draft.pass)
  }

  private applyAuthMode(server: StoredServer, draft: ServerDraft): void {
    if (draft.authMode !== undefined) {
      server.authMode = draft.authMode
      if (server.authMode === 'password') {
        delete server.key
        delete server.keyData
      } else delete server.pass
    }
    if (draft.key && draft.authMode !== 'password') {
      server.key = draft.key
      delete server.keyData
    }
  }

  private applyProxyPassword(server: StoredServer, { draft, source, prev, storage }: SavedForm): void {
    if (!storage?.proxyType || storage.proxyType === 'none') {
      delete server.proxyPass
      return
    }
    if (draft.proxyPass) server.proxyPass = this.encrypt(draft.proxyPass.trim())
    else if (source && !prev?.proxyPass && source.proxyPass) server.proxyPass = source.proxyPass
    if (!storage.proxyUser) delete server.proxyPass
  }

  private encrypt(value: string): string {
    return encryptSecret(value, this.ctx.t('err.keychain'))
  }
}
