// Terminals: an SSH shell on a server, or a shell of this computer (local-terminal.ts, node-pty).
import type { AppContext } from '../../core/app-context'
import type { ShellStream, SshClient } from '../../core/connections'
import { handle, listen } from '../../core/ipc'
import { call, cdCommand } from '../../core/shell'
import { isShell, REMOVED_TYPE_MESSAGE } from '../../../shared/servers/server-type'
import { registerLocalTerminal } from './local-terminal'
import { TerminalLogs } from './session-logs'

interface ShellRequest {
  id: string
  serverId: string
  cols: number
  rows: number
  cwd?: string
}

export async function openShell(ctx: AppContext, logs: TerminalLogs, { id, serverId, cols, rows, cwd }: ShellRequest) {
  const { connections, extension, window } = ctx
  const ticket = extension.beginConnection?.(serverId)
  let client: SshClient | undefined
  let shared = false
  try {
    const server = await ctx.servers.resolve(serverId)
    if (!isShell(server)) throw new Error(REMOVED_TYPE_MESSAGE)
    // reuse the live SSH connection (e.g. the SFTP one): a shell channel on
    // it, no fresh handshake; only connect anew when none is live — and never
    // reuse a classical-kex session while strict post-quantum mode is on
    const existing = connections.findClient(serverId, client => ctx.ssh.canReuse(client))
    shared = !!existing
    client = existing?.client ?? (await ctx.ssh.connect(server, { ticket }))
    const stream = await call<ShellStream>(client, 'shell', { term: 'xterm-256color', cols, rows })
    const opened = client
    connections.add(id, { client: opened, stream, server, sharedClient: shared })
    if (ctx.settings.logsTerminalsOf(serverId)) startLog(logs, id, server)
    stream.on('data', data => {
      const text = String(data)
      window.send('term:data', id, text)
      logs.write(id, text)
    })
    stream.on('close', () => {
      logs.stop(id)
      // a shared client belongs to the SFTP connection: only this pane goes
      if (shared) connections.drop(id)
      else opened.end()
    })
    opened.on('close', () => connections.drop(id))
    if (cwd) stream.write(`${cdCommand(cwd)}\n`)
  } catch (error) {
    if (!shared) client?.end()
    throw error
  } finally {
    extension.endConnection?.(ticket)
  }
}

/** a log that cannot be written (a folder that is not there) never stops the terminal */
function startLog(logs: TerminalLogs, id: string, server: { name?: string; host: string; user?: string }) {
  try {
    return logs.start(id, server)
  } catch (error) {
    console.error('Terminal log:', (error as Error).message)
    return null
  }
}

/** the logs of the SSH terminals: started with the terminal (Settings, or the server's own choice) or on demand */
function registerLogs(ctx: AppContext, logs: TerminalLogs): void {
  handle('termlog:folder', () => ctx.settings.termLogRoot)
  handle('termlog:pick-folder', async () => {
    const picked = await ctx.window.showOpenDialog({
      defaultPath: ctx.settings.termLogRoot,
      properties: ['openDirectory', 'createDirectory'],
    })
    return picked.canceled ? null : (picked.filePaths[0] ?? null)
  })
  handle('termlog:file', id => logs.fileOf(id))
  handle('termlog:start', id => {
    const connection = ctx.connections.get(id)
    if (!connection?.stream || !connection.server) throw new Error('err.lost')
    return logs.start(id, connection.server)
  })
}

const validResize = (id: unknown, cols: unknown, rows: unknown): boolean =>
  typeof id === 'string' &&
  id.length <= 200 &&
  Number.isSafeInteger(cols) &&
  Number.isSafeInteger(rows) &&
  (cols as number) >= 1 &&
  (cols as number) <= 1000 &&
  (rows as number) >= 1 &&
  (rows as number) <= 500

/** -> what closes the logs when the app quits */
export function registerTerminals(ctx: AppContext): { close(): void } {
  const { connections } = ctx
  const logs = new TerminalLogs(() => ctx.settings.termLogRoot)
  // eslint-disable-next-line max-params -- the signature of the IPC contract
  handle('term:open', (id, serverId, cols, rows, cwd) => openShell(ctx, logs, { id, serverId, cols, rows, cwd }))
  registerLogs(ctx, logs)
  listen('term:write', (_event, id, data) => {
    const connection = connections.get(id)
    if (connection?.pty) connection.pty.write(data)
    else connection?.stream?.write(data)
  })
  listen('term:resize', (_event, id, cols, rows) => {
    const connection = connections.get(id)
    if (!connection || !validResize(id, cols, rows)) return
    if (!connection.pty) return connection.stream?.setWindow(rows, cols, 0, 0)
    try {
      connection.pty.resize(cols, rows)
    } catch {
      // the shell already ended
    }
  })
  registerLocalTerminal(ctx)
  return { close: () => logs.stopAll() }
}
