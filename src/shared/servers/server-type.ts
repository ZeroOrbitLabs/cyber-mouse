// The connection type of a server: 'ssh' only (SFTP and a terminal). The files-only types (ftp, webdav, smb,
// removed in 2.5.18) and the cloud storage types (s3, azure, azurefiles, dropbox, onedrive, gdrive, removed in
// 2.5.17) stay listed so a saved server of one of those types is kept as it is, but it can neither be connected
// nor edited.
import type { ServerType, StoredServer } from './types'

export const isShell = (server: { type?: string }): boolean => !server.type || server.type === 'ssh'

export const REMOVED_SERVER_TYPES: readonly string[] = [
  'ftp',
  'webdav',
  'smb',
  's3',
  'azure',
  'azurefiles',
  'dropbox',
  'onedrive',
  'gdrive',
]

export const isRemovedType = (type: string | undefined): boolean => !!type && REMOVED_SERVER_TYPES.includes(type)

export const REMOVED_TYPE_MESSAGE = 'This server type was removed from Cyber Mouse; only SSH / SFTP remains'

export const TYPES: readonly string[] = []

/** the fields of a files-only server; kept as a type so saved records round-trip untouched */
export type StorageFields = Partial<StoredServer> & { type: ServerType; host: string; port: number }
/** what the form (or an imported file) sends: unchecked */
type Draft = { [key: string]: unknown }

/** the checked storage fields of a files-only server; there are none anymore, so null for SSH, an error otherwise */
export function storageFields(d: Draft): StorageFields | null {
  const type = (d.type || 'ssh') as ServerType
  if (type === 'ssh') return null
  if (isRemovedType(type)) throw new Error(REMOVED_TYPE_MESSAGE)
  throw new Error('invalid_server')
}
