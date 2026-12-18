// FileZilla's sitemanager.xml. Protocol ids (FileZilla ServerProtocol): 0 FTP (TLS when available), 1 SFTP, 3 FTPS
// implicit, 4 FTPES, 6 plain FTP; FileZilla Pro: 9 WebDAV, 19 WebDAV over http. The cloud protocols (7 S3, 10 Azure
// Files, 11 Azure Blob, 14 Google Drive, 15 Dropbox, 16 OneDrive) are skipped: those types were removed in 2.5.17.
import { ELEMENT, parseXml, TEXT, type XmlElement as Element, type XmlNode as Node } from './xml'
import { filezillaPassword } from '../client-secrets'
import { checkSize, httpsUrl, joinGroup, passwordState, type Draft, type Entry } from './common'

const FTP: Record<number, string> = { 0: 'explicit', 4: 'explicit', 3: 'implicit', 6: 'none' }
/** the types reached over HTTP: WebDAV */
const HTTP: Record<number, (host: string, port: number | undefined) => Draft> = {
  9: (host, port) => ({ type: 'webdav', url: httpsUrl(host, port) }),
  19: (host, port) => ({ type: 'webdav', url: httpsUrl(host, port, false) }),
}

function parse(xml: string): Element[] {
  checkSize(xml)
  if (/<!DOCTYPE|<!ENTITY/i.test(xml)) throw new Error('Invalid FileZilla XML')
  const errors: unknown[] = []
  const doc = parseXml(xml, errors)
  if (errors.length || doc.documentElement?.tagName !== 'FileZilla3') throw new Error('Invalid FileZilla export')
  return Array.from(doc.getElementsByTagName('Server'))
}

const childOf = (server: Element, name: string): Element | undefined =>
  Array.from(server.childNodes).find(node => node.nodeType === ELEMENT && node.nodeName === name) as Element | undefined

/** the folders around a server, from the outermost: its group */
function foldersOf(server: Element): string[] {
  const folders: string[] = []
  for (let parent: Node | null = server.parentNode; parent; parent = parent.parentNode)
    if (parent.nodeName === 'Folder') {
      const texts = Array.from(parent.childNodes).filter(node => node.nodeType === TEXT)
      folders.unshift(texts.map(node => node.nodeValue).join(''))
    }
  return folders
}

/** the type and connection fields of a protocol id; null for one Cyber Mouse does not open */
function typeOf(protocol: number, host: string, port: number | undefined, key: string): Draft | null {
  const ftp = FTP[protocol]
  if (protocol === 1) return { type: 'ssh', port: port || 22, key: key || undefined }
  if (ftp) return { type: 'ftp', security: ftp, port: port || (ftp === 'implicit' ? 990 : 21) }
  return HTTP[protocol]?.(host, port) ?? null
}

function passwordOf(server: Element): Pick<Entry, 'pass' | 'pw'> {
  const node = childOf(server, 'Pass')
  if (!node) return { pw: 'none' }
  const pass = filezillaPassword(node.textContent, node.getAttribute('encoding'))
  return pass === null ? { pw: 'locked' } : { pass, pw: passwordState(pass) }
}

function entryOf(server: Element): Entry | null {
  const value = (name: string) => childOf(server, name)?.textContent?.trim() || ''
  const host = value('Host')
  const port = Number(value('Port')) || undefined
  if (!host) return null
  const typed = typeOf(Number(value('Protocol')), host, port, value('Keyfile'))
  if (!typed) return null
  const base = { name: value('Name') || host, group: joinGroup(foldersOf(server)), host, port, user: value('User') }
  return { ...base, ...typed, ...passwordOf(server) }
}

export function filezilla(xml: string): Entry[] {
  return parse(xml)
    .map(entryOf)
    .filter(entry => entry !== null)
}
