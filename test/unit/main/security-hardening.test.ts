// Security hardening: backup import guard, download path safety, web-only
// external URLs, stale SSH agent socket.
import { describe, it } from 'vitest'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import {
  guardImportedServers,
  validateBackupPayload,
} from '../../../src/main/features/config-transfer/backup-import-guard'
import { assertNotSymlink, safeEntryName } from '../../../src/main/core/safe-path'
import { isWebUrl, safeOpenExternal } from '../../../src/main/core/open-external'
import { usableAgentSocket } from '../../../src/main/core/ssh-connector'

describe('backup import guard', () => {
  it('strips trust/routing fields and reports dangerous diffs', () => {
    const current = [{ host: 'a.example', port: 22, user: 'root', fp: 'pinned' }]
    const bundle = {
      groups: [],
      actions: [],
      paths: [],
      servers: [
        {
          host: 'a.example',
          port: 22,
          user: 'root',
          fp: 'attacker-pin',
          agentForward: true,
          proxyCommand: 'evil',
          networkAccess: { mode: 'bastion' },
          pass: 'new-password',
        },
        { host: 'b.example', port: 22, user: 'root', fp: 'imported-pin' },
      ],
    }
    const warnings = guardImportedServers(bundle as never, current as never)
    assert(warnings.some(w => w.includes('fingerprint pin would change')))
    assert(warnings.some(w => w.includes('agent forwarding')))
    assert(warnings.some(w => w.includes('proxyCommand')))
    assert(warnings.some(w => w.includes('routed/bastion')))
    assert(warnings.some(w => w.includes('password will be replaced')))
    assert(warnings.some(w => w.includes('imported host-key fingerprint')))
    for (const server of bundle.servers)
      for (const field of ['fp', 'agentForward', 'proxyCommand', 'networkAccess'])
        assert(!(field in server), `${field} stripped`)
  })
  it('validates payload shape strictly', () => {
    assert.throws(() => validateBackupPayload([]), /Invalid backup/)
    assert.throws(() => validateBackupPayload({ servers: 'x' }), /not a list/)
    assert.throws(() => validateBackupPayload(JSON.parse('{"__proto__":{}}')), /forbidden key/)
    assert.deepStrictEqual(validateBackupPayload({ servers: [] }), { servers: [] })
  })
})

describe('download path safety', () => {
  it('rejects traversal entry names', () => {
    for (const bad of ['..', '.', '../evil', '/etc/passwd', 'a/b', 'a\\b', '']) assert.throws(() => safeEntryName(bad))
    assert.equal(safeEntryName('report.pdf'), 'report.pdf')
  })
  it('refuses writing through a symlink', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cm-safe-'))
    const target = path.join(dir, 'outside.txt')
    fs.writeFileSync(target, 'x')
    const link = path.join(dir, 'link.txt')
    fs.symlinkSync(target, link)
    await assert.rejects(assertNotSymlink(link), /symbolic link/)
    await assertNotSymlink(target)
    await assertNotSymlink(path.join(dir, 'missing.txt'))
  })
})

describe('web-only external URLs', () => {
  it('allows http/https and refuses other schemes', async () => {
    assert(isWebUrl('https://example.com/x'))
    assert(isWebUrl('http://example.com'))
    for (const bad of ['file:///etc/passwd', 'smb://host/share', 'javascript:alert(1)', 'not a url'])
      assert(!isWebUrl(bad), bad)
    const opened: string[] = []
    const shell = { openExternal: async (url: string) => void opened.push(url) }
    await safeOpenExternal(shell, 'https://example.com')
    await assert.rejects(safeOpenExternal(shell, 'file:///etc/passwd'), /non-web/)
    assert.deepStrictEqual(opened, ['https://example.com/'])
  })
})

describe('stale SSH agent socket', () => {
  it('missing/invalid socket means no agent; a real socket is used', async () => {
    assert.equal(usableAgentSocket(undefined), undefined)
    assert.equal(usableAgentSocket('/nonexistent/agent.sock'), undefined)
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cm-agent-'))
    const regular = path.join(dir, 'regular')
    fs.writeFileSync(regular, 'x')
    assert.equal(usableAgentSocket(regular), undefined)
    const sock = path.join(dir, 'agent.sock')
    const server = net.createServer()
    await new Promise<void>(resolve => server.listen(sock, resolve))
    try {
      assert.equal(usableAgentSocket(sock), sock)
    } finally {
      server.close()
    }
  })
})

import { sumsDigest, verifySumsSignature } from '../../../src/main/features/updates/update-signature'
import { audit, initAuditLog } from '../../../src/main/core/audit-log'

describe('signed update checksums', () => {
  it('parses SHA256SUMS and rejects a bad signature', () => {
    const sums = `${'a'.repeat(64)}  CyberMouse-2.5.2-mac-universal.dmg\n`
    assert.equal(sumsDigest(sums, 'CyberMouse-2.5.2-mac-universal.dmg'), 'a'.repeat(64))
    assert.equal(sumsDigest(sums, 'other.dmg'), null)
    assert.equal(verifySumsSignature(sums, Buffer.alloc(64).toString('base64')), false)
    assert.equal(verifySumsSignature(sums, 'not-base64!!'), false)
  })
})

describe('audit log', () => {
  it('appends JSON lines with mode 600', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cm-audit-'))
    initAuditLog(dir)
    audit('backup.exported', { count: 3 })
    const file = path.join(dir, 'audit.log')
    const entry = JSON.parse(fs.readFileSync(file, 'utf8').trim()) as Record<string, unknown>
    assert.equal(entry.event, 'backup.exported')
    assert.equal(entry.count, 3)
    assert.equal(fs.statSync(file).mode & 0o777, 0o600)
  })
})
