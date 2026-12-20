// Opening a saved server's files. Only SSH/SFTP and the local disk remain: the files-only protocols (FTP, WebDAV,
// SMB, removed in 2.5.18) and the cloud storage types (removed in 2.5.17) fail with a clear error instead of
// connecting some other way. A saved server of a removed type is kept, never silently deleted.
import { isRemovedType, REMOVED_TYPE_MESSAGE } from '../../../shared/servers/server-type'
import type { SftpFacade } from './sftp-over'

export { sftpOver } from './sftp-over'

/** the saved server record, as far as file opening reads it */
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

export async function open(server: StorageServer, _secret: string, _extra: OpenExtra = {}): Promise<SftpFacade> {
  if (isRemovedType(server.type)) throw new Error(REMOVED_TYPE_MESSAGE)
  throw new Error(`Unsupported server type: ${server.type}`)
}
