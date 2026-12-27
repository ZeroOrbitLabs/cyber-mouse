// Opening file connections: a saved server (SSH or a storage back-end) or this computer (the local pane).
import crypto from 'node:crypto'
import os from 'node:os'
import type { OpenedConnection } from '@shared/files/types'
import type { StoredServer } from '@shared/servers/types'
import { isShell } from '../../../shared/servers/server-type'
import type { AppContext } from '../../core/app-context'
import type { FileAccess, SshClient } from '../../core/connections'
import { decryptSecret, secretContext } from '../../core/secrets'
import { call } from '../../core/shell'
import { local } from '../storage/local-storage'
import { open, sftpOver, type StorageServer } from '../storage/object-storage'
import { enhanceFileAccess } from './folder-cache'

const LOCAL_SERVER = { id: 'local', type: 'local', name: 'Local', host: '', port: 0 } as StoredServer

/** Where a transfer endpoint lives: an open connection, a server to open again, or this computer's disk. */
export interface EndpointRef {
  disk?: boolean
  connId?: string
  serverId?: string
}

export class FileConnections {
  constructor(private readonly ctx: AppContext) {}

  /** Opens a saved server and registers the connection; SSH connections go away when they close. */
  async open(serverId: string): Promise<OpenedConnection> {
    const { extension, servers } = this.ctx
    const ticket = extension.beginConnection?.(serverId)
    let client: SshClient | undefined
    try {
      const server = await servers.resolve(serverId)
      if (!isShell(server)) return await this.openStorage(server)
      client = await this.ctx.ssh.connect(server, { ticket })
      // wrapped once, here: folder cache invalidation and larger transfer chunking for every feature
      const sftp = enhanceFileAccess(await call<FileAccess>(client, 'sftp'))
      const home = await call<string>(sftp, 'realpath', '.')
      const id = crypto.randomUUID()
      this.ctx.connections.add(id, { client, sftp, server, connectMs: client.connectMs })
      client.on('close', () => this.ctx.connections.drop(id))
      this.endDrops(id, sftp, client)
      return { id, home }
    } catch (error) {
      client?.end()
      throw error
    } finally {
      extension.endConnection?.(ticket)
    }
  }

  /** The local file system: '/' is the root, or the list of drives on Windows. */
  openLocal(): OpenedConnection {
    const id = crypto.randomUUID()
    const disk = local()
    const sftp = enhanceFileAccess(sftpOver(disk) as unknown as FileAccess, { folderCache: false })
    this.ctx.connections.add(id, {
      // no folder cache on the local disk: the OS changes it behind our back, and listing it is cheap
      sftp,
      server: LOCAL_SERVER,
      local: disk,
    })
    this.endDrops(id, sftp)
    const home = os.homedir().replace(/\\/g, '/')
    return { id, home: /^[A-Za-z]:/.test(home) ? '/' + home : home }
  }

  /** Ending the file access (a request timeout does this) forgets the connection
   * and ends its SSH client, so a dead session is never reused. */
  private endDrops(id: string, sftp: FileAccess, client?: SshClient): void {
    const end = sftp.end?.bind(sftp)
    sftp.end = () => {
      try {
        end?.()
      } finally {
        client?.end()
        this.ctx.connections.drop(id)
      }
    }
  }

  /** The file access of an endpoint now: its connection if still open, another one to the same server, or a new one. */
  async resolve(ref: EndpointRef): Promise<FileAccess | null> {
    if (ref.disk) return null
    const { connections } = this.ctx
    // a connection without an SSH client (the local pane) has no kex to check
    const reusableClient = (client: SshClient | undefined): boolean => !client || this.ctx.ssh.canReuse(client)
    const reusable = (connId: string | undefined): boolean => {
      const connection = connId ? connections.get(connId) : undefined
      return !!connection?.sftp && reusableClient(connection.client)
    }
    let id = reusable(ref.connId) ? ref.connId : connections.findOpen(ref.serverId ?? '', reusableClient)
    id ??= ref.serverId === 'local' ? this.openLocal().id : (await this.open(ref.serverId ?? '')).id
    ref.connId = id
    return connections.files(id)
  }

  private async openStorage(server: StoredServer): Promise<OpenedConnection> {
    const started = Date.now()
    const sftp = (await open(
      server as StorageServer,
      decryptSecret(server.pass, secretContext.serverPass(server.id)) ?? '',
      {
        proxyPass: decryptSecret(server.proxyPass, secretContext.serverProxyPass(server.id)),
      },
    )) as unknown as FileAccess
    const id = crypto.randomUUID()
    this.ctx.connections.add(id, { sftp: enhanceFileAccess(sftp), server, connectMs: Date.now() - started })
    return { id, home: '/' }
  }
}
