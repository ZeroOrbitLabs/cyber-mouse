// The storage protocols (WebDAV, FTP, SMB) opened from a saved server and exposed through the callback API of an
// ssh2 SFTP session (sftp-over.ts), so the file explorer, the transfers and the editing work unchanged. The cloud
// storage types (S3, Azure Blob and Files, Dropbox, OneDrive, Google Drive) were removed in 2.5.17: opening a saved
// server of one of those types fails with a clear error instead of connecting some other way.
import { isRemovedType, REMOVED_TYPE_MESSAGE } from '../../../shared/servers/server-type'
import type { Backend } from './backend'
import { ftp } from './ftp-storage'
import type { Proxy } from './proxy'
import { sftpOver, type SftpFacade } from './sftp-over'
import { smb } from './smb-storage'
import { dav } from './webdav'

export { sftpOver } from './sftp-over'
export { dav, digestHeader, parseDigest } from './webdav'

/** the saved server record, as far as the storage protocols read it */
export interface StorageServer {
  type: string
  url?: string
  host?: string
  port?: number
  user?: string
  bucket?: string
  security?: string
  insecureTls?: boolean
  authMethod?: string
  domain?: string
  proxyType?: string
  proxyHost?: string
  proxyPort?: number | string
  proxyUser?: string
}

export interface OpenExtra {
  proxyPass?: string
}

type Factory = (server: StorageServer, secret: string, proxy?: Proxy) => Backend

const FACTORIES: Record<string, Factory> = {
  ftp: ({ host = '', port, security, insecureTls, user = '' }, secret, proxy) =>
    ftp({ host, port, security, insecureTls, proxy }, { user, secret }),
  smb: ({ host = '', port, bucket, domain, user = '' }, secret, proxy) =>
    smb({ host, port, share: bucket || '', domain, proxy }, { user, secret }),
  webdav: ({ url = '', insecureTls, authMethod, user = '' }, secret, proxy) =>
    dav({ url, proxy, insecureTls, authMethod }, { user, secret }),
}

export async function backendFor(server: StorageServer, secret: string, proxy?: Proxy) {
  if (isRemovedType(server.type)) throw new Error(REMOVED_TYPE_MESSAGE)
  const factory = Object.hasOwn(FACTORIES, server.type) ? FACTORIES[server.type] : undefined
  if (!factory) throw new Error(`Unsupported server type: ${server.type}`)
  return factory(server, secret, proxy)
}

function proxyOf(server: StorageServer, pass?: string): Proxy | undefined {
  if (!server.proxyType || server.proxyType === 'none') return undefined
  const { proxyType: type, proxyHost: host = '', proxyPort, proxyUser: user } = server
  return { type, host, port: Number(proxyPort), user, pass }
}

/** secret: the password of the server */
export async function open(server: StorageServer, secret: string, extra: OpenExtra = {}): Promise<SftpFacade> {
  if (isRemovedType(server.type)) throw new Error(REMOVED_TYPE_MESSAGE)
  if (!secret) throw new Error('Authentication failure: credentials required')
  const be = await backendFor(server, secret, proxyOf(server, extra.proxyPass))
  await be.ping()
  return sftpOver(be)
}
