// The connection type of a server: 'ssh' (the default: SFTP and a terminal) or a files-only type (ftp, webdav, smb),
// whose fields the form sends are checked here. The cloud storage types (s3, azure, azurefiles, dropbox, onedrive,
// gdrive) were removed in 2.5.17: a saved server of one of those types is kept as it is, but it can neither be
// connected nor edited.
import type { ServerType, StoredServer } from './types'

export const isShell = (server: { type?: string }): boolean => !server.type || server.type === 'ssh'

export const REMOVED_SERVER_TYPES: readonly string[] = ['s3', 'azure', 'azurefiles', 'dropbox', 'onedrive', 'gdrive']

export const isRemovedType = (type: string | undefined): boolean => !!type && REMOVED_SERVER_TYPES.includes(type)

export const REMOVED_TYPE_MESSAGE = 'This storage type was removed in Cyber Mouse 2.5.17'

export const TYPES: readonly string[] = ['ftp', 'webdav', 'smb']

const FTP_SECURITY = ['none', 'explicit', 'implicit']
const WEBDAV_AUTH = ['auto', 'basic', 'digest', 'bearer']
const PROXY_TYPES = ['none', 'http', 'socks5']

/** the fields of a files-only server, checked */
export type StorageFields = Partial<StoredServer> & { type: ServerType; host: string; port: number }
type Fields = Partial<StoredServer>
/** what the form (or an imported file) sends: unchecked */
type Draft = { [key: string]: unknown }

function check(valid: unknown): void {
  if (!valid) throw new Error('invalid_server')
}

/** a text of at most max characters, without control characters, trimmed */
function text(value: unknown, max: number): string {
  const found = value ?? ''
  check(typeof found === 'string' && found.length <= max && !/[\x00-\x1f]/.test(found)) // eslint-disable-line no-control-regex
  return (found as string).trim()
}

function portOf(value: unknown, fallback: number): number {
  const port = value === undefined || value === '' ? fallback : Number(value)
  check(Number.isInteger(port) && port >= 1 && port <= 65535)
  return port
}

const isHost = (host: string): boolean => !!host && !/[\s/@]/.test(host)

/** the outbound proxy of every type that speaks TCP itself (SMB goes through the operating system) */
function proxyFields(d: Draft): Fields {
  const proxyType = (d.proxyType || 'none') as NonNullable<StoredServer['proxyType']>
  check(PROXY_TYPES.includes(proxyType))
  if (proxyType === 'none') return { proxyType, proxyHost: '', proxyPort: '', proxyUser: '' }
  const proxyHost = text(d.proxyHost, 255)
  check(isHost(proxyHost))
  const proxyPort = portOf(d.proxyPort, proxyType === 'http' ? 8080 : 1080)
  return { proxyType, proxyHost, proxyPort, proxyUser: text(d.proxyUser, 128) }
}

function ftpFields(d: Draft, proxy: Fields): StorageFields {
  const host = text(d.host, 255)
  const security = (d.security || 'explicit') as string
  check(isHost(host) && FTP_SECURITY.includes(security))
  const port = portOf(d.port, security === 'implicit' ? 990 : 21)
  return { type: 'ftp', host, port, security, insecureTls: security !== 'none' && !!d.insecureTls, ...proxy }
}

function smbFields(d: Draft): StorageFields {
  const host = text(d.host, 255)
  const share = text(d.bucket, 80)
  const domain = text(d.domain, 64)
  check(isHost(host) && !host.includes('\\') && share && !/[\\/:*?"<>|]/.test(share) && /^[\w.-]*$/.test(domain))
  return { type: 'smb', host, port: portOf(d.port, 445), bucket: share, domain }
}

/** an http(s) endpoint without credentials, query or fragment */
function endpoint(url: string): URL {
  let found: URL
  try {
    found = new URL(url)
  } catch {
    throw new Error('invalid_server')
  }
  check(['http:', 'https:'].includes(found.protocol) && !found.username && !found.password)
  check(!found.search && !found.hash)
  return found
}

/** WebDAV: an endpoint over HTTP */
function webdavFields(d: Draft, proxy: Fields): StorageFields {
  const authMethod = (d.authMethod || 'auto') as string
  check(WEBDAV_AUTH.includes(authMethod))
  const url = endpoint(text(d.url, 2048))
  return {
    type: 'webdav',
    url: url.origin + url.pathname.replace(/\/+$/, ''),
    host: url.host,
    port: Number(url.port) || (url.protocol === 'https:' ? 443 : 80),
    authMethod,
    insecureTls: url.protocol === 'https:' && !!d.insecureTls,
    ...proxy,
  }
}

/** the checked storage fields of a files-only server (type, url, host, port…), null for SSH */
export function storageFields(d: Draft): StorageFields | null {
  const type = (d.type || 'ssh') as ServerType
  if (type === 'ssh') return null
  if (isRemovedType(type)) throw new Error(REMOVED_TYPE_MESSAGE)
  check(TYPES.includes(type))
  if (type === 'smb') return smbFields(d)
  const proxy = proxyFields(d)
  return type === 'ftp' ? ftpFields(d, proxy) : webdavFields(d, proxy)
}
