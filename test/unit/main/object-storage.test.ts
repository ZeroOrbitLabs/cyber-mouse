// Object storage: the storage fields a server form saves, WebDAV against an in-memory server, and the cloud types
// removed in 2.5.17 (S3, Azure Blob and Files, Dropbox, OneDrive, Google Drive), which must refuse to open.
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import { open } from '../../../src/main/features/storage/object-storage'
import { REMOVED_SERVER_TYPES, REMOVED_TYPE_MESSAGE, storageFields } from '../../../src/shared/servers/server-type'
import { bodyOf, call, listen, stop } from './storage-harness'

/** the fields of a valid draft */
const fields = (draft: Record<string, unknown>) => storageFields(draft)!

describe('storage fields', () => {
  it('defaults the FTP port from its security, and checks both', () => {
    expect(storageFields({ type: 'ftp', host: 'ftp.example.com' })).toEqual({
      type: 'ftp',
      host: 'ftp.example.com',
      port: 21,
      security: 'explicit',
      insecureTls: false,
      proxyType: 'none',
      proxyHost: '',
      proxyPort: '',
      proxyUser: '',
    })
    expect(fields({ type: 'ftp', host: 'h', security: 'implicit' }).port).toBe(990)
    expect(() => storageFields({ type: 'ftp', host: 'h', port: 70000 })).toThrow(/invalid_server/)
    expect(() => storageFields({ type: 'ftp', host: 'h', security: 'x' })).toThrow(/invalid_server/)
  })

  it('requires the share of an SMB server', () => {
    expect(storageFields({ type: 'smb', host: 'nas', bucket: 'docs' })).toEqual({
      type: 'smb',
      host: 'nas',
      port: 445,
      bucket: 'docs',
      domain: '',
    })
    expect(() => storageFields({ type: 'smb', host: 'nas' })).toThrow(/invalid_server/)
  })

  it('checks a WebDAV address, its login method and its certificate option', () => {
    expect(() => storageFields({ type: 'webdav', url: 'ftp://x' })).toThrow(/invalid_server/)
    expect(() => storageFields({ type: 'webdav', url: 'https://u:p@x' })).toThrow(/invalid_server/)
    expect(fields({ type: 'webdav', url: 'https://d.example.com/dav' }).authMethod).toBe('auto')
    const digest = { type: 'webdav', url: 'https://d.example.com', authMethod: 'digest', insecureTls: true }
    expect(fields(digest).insecureTls).toBe(true)
    // only meaningful over https
    expect(fields({ type: 'webdav', url: 'http://d.example.com', insecureTls: true }).insecureTls).toBe(false)
    const ntlm = { type: 'webdav', url: 'https://d.example.com', authMethod: 'ntlm' }
    expect(() => storageFields(ntlm)).toThrow(/invalid_server/)
  })

  it('checks a proxy, and leaves SMB to the operating system', () => {
    const socks = { type: 'ftp', host: 'h', proxyType: 'socks5', proxyHost: 'p.example.com', proxyUser: 'u' }
    expect(fields(socks).proxyPort).toBe(1080)
    const dav = { type: 'webdav', url: 'https://d.example.com', proxyType: 'http', proxyHost: 'p', proxyPort: '3128' }
    expect(fields(dav).proxyPort).toBe(3128)
    expect(() => storageFields({ type: 'webdav', url: 'https://d.example.com', proxyType: 'http' })).toThrow(
      /invalid_server/,
    )
    expect(() => storageFields({ type: 'ftp', host: 'h', proxyType: 'ftp', proxyHost: 'p' })).toThrow(/invalid_server/)
    const smb = { type: 'smb', host: 'nas', bucket: 'docs', proxyType: 'http', proxyHost: 'p' }
    expect(fields(smb).proxyType).toBeUndefined()
  })
})

describe('WebDAV', () => {
  const files = new Map<string, Buffer | null>([
    ['/dir', null],
    ['/dir/a.txt', Buffer.from('hello')],
  ])
  const entry = (k: string) => {
    const file = files.get(k)
    const type = file
      ? `<d:resourcetype/><d:getcontentlength>${file.length}</d:getcontentlength>`
      : '<d:resourcetype><d:collection/></d:resourcetype>'
    return `<d:response><d:href>${k}${file === null ? '/' : ''}</d:href><d:propstat><d:prop>${type}</d:prop></d:propstat></d:response>`
  }
  const propfind = (p: string, depth: string, res: http.ServerResponse) => {
    if (p !== '/' && !files.has(p)) {
      res.statusCode = 404
      return res.end()
    }
    const level = p === '/' ? 2 : p.split('/').length + 1
    const kids = [...files.keys()].filter(k => (p === '/' || k.startsWith(p + '/')) && k.split('/').length === level)
    res.statusCode = 207
    res.end(`<d:multistatus xmlns:d="DAV:">${[p, ...(depth === '1' ? kids : [])].map(entry).join('')}</d:multistatus>`)
  }
  const server = http.createServer(async (req, res) => {
    const p = decodeURIComponent(req.url ?? '/')
    if (req.headers.authorization !== 'Basic ' + Buffer.from('me:pw').toString('base64')) {
      res.statusCode = 401
      return res.end()
    }
    const body = await bodyOf(req)
    if (req.method === 'PROPFIND') return propfind(p, String(req.headers.depth), res)
    if (req.method === 'PUT') files.set(p, body)
    if (req.method === 'DELETE') files.delete(p)
    if (req.method === 'GET' && files.get(p)) return res.end(files.get(p))
    res.statusCode = req.method === 'PUT' ? 201 : req.method === 'DELETE' ? 204 : 404
    res.end()
  })
  const tmp = path.join(os.tmpdir(), 'cd-dav-' + process.pid)
  let url = ''

  beforeAll(async () => {
    url = `http://127.0.0.1:${await listen(server)}`
  })
  afterAll(() => {
    stop(server)
    fs.rmSync(tmp, { force: true })
  })

  it('refuses a wrong password', async () => {
    await expect(open({ type: 'webdav', url, user: 'me' }, 'bad')).rejects.toThrow(/Authentication failure/)
  })

  it('lists, downloads, uploads and deletes', async () => {
    const s = await open({ type: 'webdav', url, user: 'me' }, 'pw')
    const listed = (await call(s, 'readdir', '/dir')) as Array<{ filename: string }>
    expect(listed.map(e => e.filename)).toEqual(['a.txt'])
    await call(s, 'fastGet', '/dir/a.txt', tmp)
    expect(fs.readFileSync(tmp, 'utf8')).toBe('hello')
    fs.writeFileSync(tmp, 'bye')
    await call(s, 'fastPut', tmp, '/dir/b.txt')
    expect(files.get('/dir/b.txt')?.toString()).toBe('bye')
    await call(s, 'unlink', '/dir/b.txt')
    expect(files.has('/dir/b.txt')).toBe(false)
  })
})

describe('removed cloud types', () => {
  it('refuses to save or open a server of a removed type, with a clear error', async () => {
    for (const type of REMOVED_SERVER_TYPES) {
      expect(() => storageFields({ type, host: 'h', url: 'https://h.example.com', user: 'u' }), type).toThrow(
        REMOVED_TYPE_MESSAGE,
      )
      // never silently connected (not as WebDAV, not without a secret either)
      await expect(open({ type, url: 'https://h.example.com', user: 'u' }, 'secret'), type).rejects.toThrow(
        REMOVED_TYPE_MESSAGE,
      )
      await expect(open({ type, url: 'https://h.example.com', user: 'u' }, ''), type).rejects.toThrow(
        REMOVED_TYPE_MESSAGE,
      )
    }
  })

  it('refuses an unknown type instead of treating it as WebDAV', async () => {
    await expect(open({ type: 'carrier-pigeon', url: 'https://h.example.com', user: 'u' }, 'secret')).rejects.toThrow(
      /Unsupported server type/,
    )
  })
})
