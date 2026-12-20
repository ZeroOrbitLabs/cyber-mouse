// A Cyberduck bookmark (.duck, an XML plist) as a server; null for a protocol Cyber Mouse does not open. The passwords
// stay in the system keychain (pw: 'external').
import type { Entry } from './common'

type Bookmark = Record<string, string>
type Base = Pick<Entry, 'name' | 'host' | 'user' | 'pw'>

const unxml = (text: string): string =>
  text
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&')

/** the flat key/string pairs (nested dicts are left aside: no field read here lives in one) */
function bookmarkOf(xml: string): Bookmark {
  const bookmark: Bookmark = {}
  for (const [, key, value] of xml.matchAll(/<key>([^<]+)<\/key>\s*<string>([^<]*)<\/string>/g))
    bookmark[key as string] ??= unxml(value as string)
  return bookmark
}

const READERS: Record<string, (base: Base, bookmark: Bookmark, port: number | undefined) => Entry> = {
  sftp: (base, bookmark, port) =>
    ({ ...base, port: port || 22, key: bookmark['Private Key File'] || undefined }) as Entry,
}

export function parseDuck(xml: string): Entry | null {
  const bookmark = bookmarkOf(xml)
  const read = Object.hasOwn(READERS, bookmark.Protocol ?? '') ? READERS[bookmark.Protocol as string] : undefined
  if (!bookmark.Hostname || !read) return null
  const base: Base = {
    name: bookmark.Nickname || bookmark.Hostname,
    host: bookmark.Hostname,
    user: bookmark.Username || '',
    pw: 'external',
  }
  return read(base, bookmark, Number(bookmark.Port) || undefined)
}
