// Saving a server from the form: validation, storage fields, credentials (encrypted), duplication.
//
// The edit happens on a copy and replaces the live record only after a
// successful persist, so an encrypt/persist failure cannot leave a
// half-edited server (or a deleted password) in memory for a later unrelated
// save to cement. The host-key pin survives every edit except a host/port
// change the user explicitly confirms; secret blobs are bound to this
// server's context, so copied credentials are re-encrypted, never transplanted.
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
import { audit } from '../../core/audit-log'
import { decryptSecret, encryptSecret, migrateSecret, secretContext } from '../../core/secrets'
import * as localSshKeys from '../keys/local-ssh-keys'
import * as serverOptionsModule from './server-options'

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

const sameHost = (a: string, b: string): boolean => a.trim().toLowerCase() === b.trim().toLowerCase()

function validateDraft(draft: ServerDraft, prev: StoredServer | undefined, source: StoredServer | undefined): void {
  if (isRemovedType(draft.type) || isRemovedType(prev?.type) || isRemovedType(source?.type))
    throw new Error(REMOVED_TYPE_MESSAGE)
  if (draft.authMode !== undefined && !['password', 'key'].includes(draft.authMode)) throw Error('invalid_auth_mode')
  if (draft.pass && String(draft.pass).length > 4096) throw new Error('invalid_server')
  if (draft.key) localSshKeys.readPrivateKey(draft.key)
}

export class ServerEditor {
  constructor(private readonly ctx: AppContext) {}

  private get servers(): StoredServer[] {
    return this.ctx.config.servers
  }

  async save(draft: ServerDraft): Promise<PublicServer[]> {
    const { extension } = this.ctx
    if (!draft || typeof draft !== 'object') throw new Error('invalid_server')
    const prev = draft.id ? this.servers.find(s => s.id === draft.id) : undefined
    const source = draft.copyFrom ? this.servers.find(s => s.id === draft.copyFrom) : undefined
    validateDraft(draft, prev, source)
    if (extension.handlesServerData(draft)) return extension.saveServer(draft)
    const options = serverOptionsModule.serverOptions(draft, prev ?? source)
    const networkAccess = await extension.validateServer?.(draft)
    const storage = storageFields(draft)
    const server = this.fill(draft, storage, options, prev)
    if (networkAccess !== undefined) server.networkAccess = networkAccess
    this.applyCredentials(server, { draft, prev, source, storage })
    const pinReset = await this.checkPinReset(prev, server)
    const next = prev ? this.servers.map(s => (s.id === prev.id ? server : s)) : [...this.servers, server]
    this.ctx.config.replaceList('servers', next)
    if (pinReset && prev) this.finishPinReset(prev, server)
    return this.ctx.servers.list()
  }

  private finishPinReset(prev: StoredServer, server: StoredServer): void {
    // only after the edit is safely persisted
    try {
      this.ctx.hostKeyPins.forget(prev.host, prev.port)
    } catch (error) {
      console.warn('Old host-key pin could not be forgotten:', (error as Error).message)
    }
    audit('hostkey.pin_reset', {
      server: server.name,
      from: `${prev.host}:${prev.port}`,
      to: `${server.host}:${server.port}`,
    })
  }

  /**
   * A host/port change drops the trusted fingerprint only with explicit
   * confirmation. Returns true when the pin must be forgotten after persist.
   */
  private async checkPinReset(prev: StoredServer | undefined, server: StoredServer): Promise<boolean> {
    if (!prev) return false
    if (sameHost(prev.host, server.host) && prev.port === server.port) {
      server.fp = prev.fp
      return false
    }
    const pinned = !!prev.fp || this.ctx.hostKeyPins.has(prev.host, prev.port)
    if (!pinned) {
      delete server.fp
      return false
    }
    const { response } = await this.ctx.window.showMessageBox({
      type: 'warning',
      buttons: [this.ctx.t('hostkey.pin_reset'), this.ctx.t('btn.cancel')],
      defaultId: 1,
      cancelId: 1,
      message: this.ctx.t('hostkey.pin_reset_title', { server: prev.name }),
      detail: this.ctx.t('hostkey.pin_reset_detail', {
        from: `${prev.host}:${prev.port}`,
        to: `${server.host}:${server.port}`,
      }),
    })
    if (response !== 0) throw new Error('hostkey_pin_kept')
    delete server.fp
    return true
  }

  private identity(draft: ServerDraft, storage: StorageFields | null): { host: string; user: string | undefined } {
    const { host, user } = storage
      ? { host: storage.host, user: draft.user?.trim() }
      : fixSwappedAddress(draft.host ?? '', draft.user)
    if (!host || !user) throw new Error(this.ctx.t(storage ? 'err.url_user_required' : 'err.host_user_required'))
    if (!storage) checkPort(draft)
    return { host, user }
  }

  /** A copy of the saved server being edited, or a fresh record. */
  private fill(
    draft: ServerDraft,
    storage: StorageFields | null,
    options: object,
    prev: StoredServer | undefined,
  ): StoredServer {
    const name = draft.name?.trim()
    const { host, user } = this.identity(draft, storage)
    const server: StoredServer = prev
      ? (JSON.parse(JSON.stringify(prev)) as StoredServer)
      : { id: crypto.randomUUID(), name: '', host: '', port: 22 }
    Object.assign(server, options, { name: name || host, host, port: +(draft.port ?? 0) || 22, user }, storage)
    if ('group' in draft) this.applyGroup(server, draft.group)
    return server
  }

  private applyGroup(server: StoredServer, group: string | undefined): void {
    if (group && this.ctx.config.groups.some(g => g.id === group)) server.group = group
    else delete server.group
  }

  private applyCredentials(server: StoredServer, form: SavedForm): void {
    const { draft, prev, source } = form
    this.applyAuthMode(server, draft)
    if (source && !prev && !draft.pass) this.applyDuplicate(server, draft, source)
    else if (prev && !draft.pass && server.pass) {
      // keeping the saved password: migrate a legacy blob to the bound format
      server.pass = migrateSecret(server.pass, secretContext.serverPass(server.id))
    }
    this.applyProxyPassword(server, form)
    if (draft.pass && draft.authMode !== 'key')
      server.pass = encryptSecret(draft.pass, this.ctx.t('err.keychain'), secretContext.serverPass(server.id))
  }

  private applyDuplicate(server: StoredServer, draft: ServerDraft, source: StoredServer): void {
    // duplicating: credentials are re-encrypted for the new server's
    // context; the host-key pin is never copied to a new record
    if (draft.authMode !== 'key' && source.pass)
      server.pass = this.reencrypt(
        source.pass,
        secretContext.serverPass(source.id),
        secretContext.serverPass(server.id),
      )
    if (draft.authMode !== 'password' && !draft.key) server.key = source.key
    delete server.fp
  }

  private reencrypt(blob: string, fromContext: string, toContext: string): string {
    const plain = decryptSecret(blob, fromContext)
    if (plain === undefined) throw new Error(this.ctx.t('err.keychain'))
    return encryptSecret(plain, this.ctx.t('err.keychain'), toContext)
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
    if (draft.proxyPass)
      server.proxyPass = encryptSecret(
        draft.proxyPass.trim(),
        this.ctx.t('err.keychain'),
        secretContext.serverProxyPass(server.id),
      )
    else if (source && !prev && source.proxyPass)
      server.proxyPass = this.reencrypt(
        source.proxyPass,
        secretContext.serverProxyPass(source.id),
        secretContext.serverProxyPass(server.id),
      )
    else if (prev && server.proxyPass)
      server.proxyPass = migrateSecret(server.proxyPass, secretContext.serverProxyPass(server.id))
    if (!storage.proxyUser) delete server.proxyPass
  }
}
