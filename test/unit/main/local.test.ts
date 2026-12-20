import { it } from 'vitest'
import { Readable } from 'node:stream'
import assert from 'node:assert'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import * as typed1 from '../../../src/main/features/storage/local-storage'
import * as typed3 from '../../../src/main/features/storage/object-storage'

// loose data on purpose: the modules are called untyped
const { local }: any = typed1
const { sftpOver }: any = typed3

it('local storage', async () => {
  // Local backend (the local pane).

  const call = (s, m, ...a) => new Promise<any>((ok, ko) => s[m](...a, (e, v) => (e ? ko(e) : ok(v))))
  const text = async stream => {
    const c: any[] = []
    for await (const x of stream) c.push(x)
    return Buffer.concat(c).toString()
  }

  await (async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cd-local-'))
    try {
      const be = local({ root })
      const s = sftpOver(be)
      await be.ping()
      await call(s, 'mkdir', '/d')
      await call(s, 'writeFile', '/d/a b.txt', 'hello')
      assert.deepStrictEqual(
        (await call(s, 'readdir', '/d')).map(e => e.filename),
        ['a b.txt'],
      )
      assert.strictEqual((await call(s, 'stat', '/d/a b.txt')).size, 5)
      assert.strictEqual((await call(s, 'stat', '/d')).isDirectory(), true)
      assert(fs.existsSync(path.join(root, 'd', 'a b.txt')), 'confined to its root')
      await assert.rejects(call(s, 'stat', '/nope'), /No such file/)
      await assert.rejects(call(s, 'stat', '/../../etc/passwd'), /No such file/, 'cannot escape the root')
      // resume: reads from an offset, writes from an offset
      assert.strictEqual(await text(s.createReadStream('/d/a b.txt')), 'hello')
      assert.strictEqual(await text(await be.get('/d/a b.txt', 2)), 'llo')
      await be.putStream('/d/a b.txt', Readable.from(['LO!']), 3)
      assert.strictEqual(fs.readFileSync(path.join(root, 'd', 'a b.txt'), 'utf8'), 'helLO!')
      await new Promise<any>((ok, ko) => {
        const w = s.createWriteStream('/d/w.txt')
        w.on('finish', ok).on('error', ko)
        w.end('streamed')
      })
      assert.strictEqual(fs.readFileSync(path.join(root, 'd', 'w.txt'), 'utf8'), 'streamed')
      if (process.platform !== 'win32') {
        await call(s, 'chmod', '/d/w.txt', 0o600)
        assert.strictEqual((await call(s, 'readdir', '/d')).find(e => e.filename === 'w.txt').attrs.mode & 0o777, 0o600)
      }
      await call(s, 'rename', '/d', '/d2')
      assert(fs.existsSync(path.join(root, 'd2', 'w.txt')))
      await call(s, 'unlink', '/d2/w.txt')
      await call(s, 'unlink', '/d2/a b.txt')
      await call(s, 'rmdir', '/d2')
      assert.deepStrictEqual(await call(s, 'readdir', '/'), [])
      // Windows: '/' lists drives and '/C:/x' maps to 'C:\x' (path mapping only)
      assert.strictEqual(local({ platform: 'win32' }).nativePath('/C:/Users/me'), 'C:\\Users\\me')
      await assert.rejects(local({ platform: 'win32' }).stat('/Users'), /No such file/)
    } finally {
      fs.rmSync(root, { recursive: true, force: true })
    }

    console.log('local ok')
  })()
})
