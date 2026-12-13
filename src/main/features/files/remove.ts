// Deleting files: for good on a server, to the Trash / Recycle Bin in the local pane.
import { shell } from 'electron'
import type { AppContext } from '../../core/app-context'
import type { FileAccess } from '../../core/connections'
import { call } from '../../core/shell'
import { invalidateFolder, invalidateParentOf } from './folder-cache'
import { BoundedPool, lstat, mapBounded, readdir, safeChildPath, SFTP_META_PARALLEL } from './sftp'

/**
 * A tree is deleted children-first, siblings in parallel: the pool caps the requests in flight across the
 * whole tree (not per folder), and links are unlinked, never followed into their target.
 */
export async function removeTree(
  files: FileAccess,
  path: string,
  pool = new BoundedPool(SFTP_META_PARALLEL),
): Promise<void> {
  if (!(await pool.run(() => lstat(files, path))).isDirectory()) return pool.run(() => call(files, 'unlink', path))
  const entries = await pool.run(() => readdir(files, path))
  const children = entries.map(entry => {
    const child = safeChildPath(path, entry.filename)
    if (!child) throw new Error('unsafe entry name in folder listing')
    return child
  })
  await mapBounded(children, SFTP_META_PARALLEL, child => removeTree(files, child, pool))
  await pool.run(() => call(files, 'rmdir', path))
}

export async function removePaths(ctx: AppContext, connId: string, paths: string[]): Promise<void> {
  const local = ctx.connections.get(connId)?.local
  const files = ctx.connections.files(connId)
  // the selected roots go one after another (each tree already pipelines); a failure stops the rest
  for (const path of paths) {
    try {
      if (local) await shell.trashItem(local.nativePath(path))
      else await removeTree(files, path)
    } finally {
      // the Trash route bypasses the file-access wrapper, and a partial delete still changed the folder
      invalidateParentOf(files, path)
      invalidateFolder(files, path, true)
    }
  }
}
