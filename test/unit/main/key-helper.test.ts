// Key helper manager: passphrase crosses once on stdin, READY/ERROR and
// the Touch ID approval round-trip are honored, a running helper is reused.
import { describe, it } from 'vitest'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { KeyHelperManager } from '../../../src/main/core/key-helper'

function fakeHelper(dir: string, script: string): string {
  const file = path.join(dir, 'fake-helper.sh')
  fs.writeFileSync(file, `#!/bin/sh\n${script}\n`, { mode: 0o755 })
  return file
}

describe('key helper manager', () => {
  it('starts the helper, reuses it, and gates signatures on approval', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kh-'))
    const log = path.join(dir, 'log')
    const binary = fakeHelper(
      dir,
      `read pass; echo "pass=$pass args=$*" >> ${log}; echo READY; echo "SIGN_REQUEST 7"; read decision; echo "decision=$decision" >> ${log}; cat >/dev/null`,
    )
    let approvals = 0
    const manager = new KeyHelperManager(binary, path.join(dir, 'run'), async () => {
      approvals++
      return true
    })
    const first = await manager.socketFor('/keys/id', 'secret-pass', true)
    assert('socket' in first)
    const second = await manager.socketFor('/keys/id', 'secret-pass', true)
    assert.deepEqual(second, first)
    await new Promise(resolve => setTimeout(resolve, 300))
    const text = fs.readFileSync(log, 'utf8')
    assert(text.includes(`pass=${Buffer.from('secret-pass').toString('base64')}`))
    assert(text.includes('--require-approval'))
    assert(text.includes('decision=APPROVE 7'))
    assert.equal(approvals, 1)
    manager.dispose()
  })

  it('reports need-passphrase and does not cache the failure', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kh-'))
    const binary = fakeHelper(dir, 'read pass; echo "ERROR need-passphrase"')
    const manager = new KeyHelperManager(binary, path.join(dir, 'run'), async () => true)
    assert.deepEqual(await manager.socketFor('/keys/id', undefined, false), { error: 'need-passphrase' })
    assert.deepEqual(await manager.socketFor('/keys/id', undefined, false), { error: 'need-passphrase' })
    manager.dispose()
  })

  it('missing binary is an io error (direct fallback)', async () => {
    const manager = new KeyHelperManager('/nonexistent/key-helper', os.tmpdir(), async () => true)
    assert.deepEqual(await manager.socketFor('/keys/id', 'x', false), { error: 'io' })
  })
})
