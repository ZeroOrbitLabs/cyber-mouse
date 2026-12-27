// Direct SSH/SFTP connection test (no bastion): validates the draft, uses
// stored credentials only for the same endpoint, checks SFTP, and supports
// real cancellation during the handshake via the raw client handle.
import crypto from 'node:crypto'
import type { ServerDraft, StoredServer } from '@shared/servers/types'
import { fixSwappedAddress } from '../../../shared/servers/address'
import { isRemovedType, REMOVED_TYPE_MESSAGE } from '../../../shared/servers/server-type'
import type { AppContext } from '../../core/app-context'
import { audit } from '../../core/audit-log'
import { handle } from '../../core/ipc'
import { encryptSecret, secretContext } from '../../core/secrets'
import { readPrivateKey } from '../keys/local-ssh-keys'

interface TestAttempt {
  serverId: string
  cancel: () => void
}
const testAttempts = new Map<string, TestAttempt>()

const validPort = (port: number): boolean => Number.isInteger(port) && port >= 1 && port <= 65535

function validateTestDraft(draft: ServerDraft): { host: string; user: string; port: number } {
  if (!draft || typeof draft !== 'object') throw new Error('invalid_server')
  if (isRemovedType(draft.type) || (draft.type && draft.type !== 'ssh')) throw new Error(REMOVED_TYPE_MESSAGE)
  const { host, user } = fixSwappedAddress(draft.host ?? '', draft.user)
  const port = Number(draft.port ?? 22)
  if (!host || !user || !validPort(port)) throw new Error('invalid_server')
  if (draft.key) readPrivateKey(draft.key)
  return { host, user: user as string, port }
}

const sameHostPort = (server: StoredServer, host: string, port: number): boolean =>
  server.host.trim().toLowerCase() === host.trim().toLowerCase() && server.port === port

function findSameEndpoint(ctx: AppContext, draft: ServerDraft, host: string, port: number): StoredServer | undefined {
  const existing = draft.id ? ctx.config.servers.find(s => s.id === draft.id) : undefined
  return existing && sameHostPort(existing, host, port) ? existing : undefined
}

function buildTestServer(ctx: AppContext, draft: ServerDraft): StoredServer {
  const { host, user, port } = validateTestDraft(draft)
  const existing = findSameEndpoint(ctx, draft, host, port)
  const sameEndpoint = !!existing
  const id = existing?.id ?? crypto.randomUUID()
  const server: StoredServer = {
    id,
    name: (draft.name ?? '').trim() || host,
    host,
    port,
    user,
    type: 'ssh',
    authMode: draft.authMode,
    key: draft.key || (sameEndpoint ? existing?.key : undefined),
    // no fp: trust comes only from the local pin store, never the record
    // same-endpoint credentials only: a changed endpoint gets no stored secret
  }
  applyTestPassword(ctx, draft, server, sameEndpoint ? existing : undefined)
  return server
}

function applyTestPassword(
  ctx: AppContext,
  draft: ServerDraft,
  server: StoredServer,
  existing: StoredServer | undefined,
): void {
  if (draft.pass) {
    if (String(draft.pass).length > 4096) throw new Error('invalid_server')
    server.pass = encryptSecret(String(draft.pass), ctx.t('err.keychain'), secretContext.serverPass(server.id))
  } else if (existing?.pass) {
    server.pass = existing.pass
  }
}

type TestClient = Awaited<ReturnType<AppContext['ssh']['connect']>>

function checkSftp(client: TestClient): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('SFTP check timed out')), 15_000)
    const sftpOf = client.sftp as ((cb: (error: Error | undefined, sftp: { end(): void }) => void) => void) | undefined
    if (!sftpOf) {
      clearTimeout(timer)
      reject(new Error('SFTP is not available on this connection'))
      return
    }
    sftpOf((error, sftp) => {
      clearTimeout(timer)
      if (error) reject(error)
      else {
        sftp.end()
        resolve()
      }
    })
  })
}

async function testConnection(ctx: AppContext, draft: ServerDraft, attemptId: string): Promise<{ ok: true }> {
  if (typeof attemptId !== 'string' || !attemptId || attemptId.length > 200) throw new Error('invalid_attempt')
  const server = buildTestServer(ctx, draft)
  const progress = (phase: string, role?: string) =>
    ctx.window.sendUntyped('bastions:progress', { attemptId, phase, role })
  progress('checking_config')
  let rawClient: { destroy?: () => void; end: () => void } | undefined
  let client: TestClient | undefined
  let cancelled = false
  let timedOut = false
  const attempt: TestAttempt = {
    serverId: server.id,
    cancel: () => {
      cancelled = true
      try {
        rawClient?.destroy?.()
        rawClient?.end()
        client?.end()
      } catch {
        /* already closed */
      }
    },
  }
  testAttempts.set(attemptId, attempt)
  const timeout = setTimeout(() => {
    timedOut = true
    attempt.cancel()
  }, 60_000)
  try {
    progress('connecting', 'target')
    // onClient exposes the raw client during the handshake, so cancel/timeout
    // really abort the attempt instead of waiting for it to finish
    client = await ctx.ssh.connect(server, {
      onClient: c => {
        rawClient = c
        if (cancelled) {
          // cancel/timeout fired before the client existed: abort now
          try {
            c.destroy?.()
            c.end()
          } catch {
            /* already closed */
          }
        }
      },
    })
    if (cancelled) throw new Error('cancelled')
    progress('checking_sftp')
    await checkSftp(client)
    progress('ready')
    audit('connection.tested', { host: server.host, port: server.port, ok: true })
    return { ok: true }
  } catch (error) {
    audit('connection.tested', { host: server.host, port: server.port, ok: false })
    throw testError(error, timedOut, cancelled)
  } finally {
    clearTimeout(timeout)
    testAttempts.delete(attemptId)
    try {
      client?.end()
    } catch {
      /* already closed */
    }
  }
}

function testError(error: unknown, timedOut: boolean, cancelled: boolean): unknown {
  if (timedOut) return new Error('connection test timed out', { cause: error })
  if (cancelled) return new Error('cancelled', { cause: error })
  return error
}

export function registerTestConnection(ctx: AppContext): void {
  handle('bastions:test', (draft, attemptId) => testConnection(ctx, draft as ServerDraft, attemptId) as Promise<never>)
  handle('bastions:cancel', attemptId => {
    testAttempts.get(String(attemptId))?.cancel()
  })
  handle('bastions:cancel-server', serverId => {
    for (const attempt of testAttempts.values()) if (attempt.serverId === serverId) attempt.cancel()
  })
}
