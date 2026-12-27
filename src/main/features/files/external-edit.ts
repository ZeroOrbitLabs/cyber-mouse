// "Edit with…": the file is downloaded to a temporary folder, opened in the chosen application, and sent back to the
// server each time it is saved. Files of the local pane are opened in place.
import { execFile } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path, { posix } from 'node:path'
import { shell } from 'electron'
import type { AppContext } from '../../core/app-context'
import type { Connection } from '../../core/connections'
import { handle } from '../../core/ipc'
import { call } from '../../core/shell'
import { safeEntryName } from '../../core/safe-path'
import { isValidDefaultEditor } from '../../core/settings-store'
import { invalidateParentOf } from './folder-cache'
import { downloadCapped, stat } from './sftp'

const WATCH_INTERVAL = 700
/** an external edit downloads the whole file first; cap it like a drag-out */
export const MAX_EDIT_BYTES = 300 * 1024 * 1024

/**
 * The renderer may only name an application the settings validator accepts:
 * on macOS an app name or an existing .app bundle, elsewhere an existing
 * absolute executable. Anything else is refused, never handed to execFile.
 */
export function validAppPath(appPath: string | undefined, isMac: boolean): boolean {
  if (appPath === undefined) return true
  if (!isValidDefaultEditor(appPath) || appPath === 'internal' || appPath === 'system') return false
  if (!path.isAbsolute(appPath)) return isMac
  try {
    const st = fs.statSync(appPath)
    return isMac ? st.isDirectory() && appPath.endsWith('.app') : st.isFile()
  } catch {
    return false
  }
}

function openWith(file: string, appPath: string | undefined, isMac: boolean): void {
  if (!appPath) void shell.openPath(file)
  else if (isMac) execFile('open', ['-a', appPath, file], () => {})
  else execFile(appPath, [file], () => {})
}

interface EditedCopy {
  connId: string
  connection: Connection
  local: string
  remote: string
  mode?: number
}

/** Sends the file back to the server each time the application saves it. */
function watchCopy(ctx: AppContext, { connId, connection, local, remote, mode }: EditedCopy): void {
  const { t, window } = ctx
  const name = posix.basename(remote)
  fs.watchFile(local, { interval: WATCH_INTERVAL }, async (current, previous) => {
    if (current.mtimeMs === previous.mtimeMs || !connection.sftp) return
    try {
      await call(connection.sftp, 'fastPut', local, remote)
      if (mode !== undefined && connection.sftp.chmod)
        await call(connection.sftp, 'chmod', remote, mode & 0o777).catch(() => {})
      invalidateParentOf(connection.sftp, remote)
      window.send('toast', t('t.file_sent', { name }))
      window.send('sftp:changed', connId, posix.dirname(remote), name)
    } catch (error) {
      invalidateParentOf(connection.sftp, remote)
      window.send('toast', t('t.send_failed', { name, error: (error as Error).message }), true)
    }
  })
}

export function registerExternalEdit(ctx: AppContext): void {
  const { isMac } = ctx.platform
  handle('sftp:edit', async (connId, remote, appPath) => {
    const connection = ctx.connections.get(connId)
    if (!connection) throw new Error(ctx.t('err.lost'))
    if (!validAppPath(appPath, isMac)) throw new Error('invalid_app')
    if (connection.local) return openWith(connection.local.nativePath(remote), appPath, isMac)
    const files = ctx.connections.files(connId)
    const st = await stat(files, remote)
    if (st.size > MAX_EDIT_BYTES) throw new Error(ctx.t('err.drag_too_big', { size: '300 MB' }))
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cyberdog-'))
    const local = path.join(dir, safeEntryName(posix.basename(remote)))
    connection.tmp.push(dir)
    await downloadCapped(files, remote, local, { maxBytes: MAX_EDIT_BYTES, mode: 0o600 })
    watchCopy(ctx, { connId, connection, local, remote, mode: st.modeKnown === false ? undefined : st.mode })
    openWith(local, appPath, isMac)
  })
}
