// Deleting files: for good on a server, to the Trash / Recycle Bin in the local pane.
import { shell } from 'electron'
import type { AppContext } from '../../core/app-context'
import type { FileAccess } from '../../core/connections'
import { call } from '../../core/shell'
import { invalidateFolder, invalidateParentOf } from './folder-cache'
import {
  BoundedPool,
  lstat,
  mapBounded,
  MAX_TREE_DEPTH,
  MAX_TREE_ENTRIES,
  readdir,
  safeChildPath,
  SFTP_META_PARALLEL,
} from './sftp'

/**
 * A tree is deleted children-first, siblings in parallel: the pool caps the requests in flight across the
 * whole tree (not per folder), and links are unlinked, never followed into their target.
 */
export async function removeTree(
  files: FileAccess,
  path: string,
  pool = new BoundedPool(SFTP_META_PARALLEL),
  walk: { depth: number; budget: { left: number } } = { depth: 0, budget: { left: MAX_TREE_ENTRIES } },
): Promise<void> {
  if (walk.depth > MAX_TREE_DEPTH) throw new Error('Folder nesting too deep to delete: ' + path)
  const st = await pool.run(() => lstat(files, path))
  if (!st.isDirectory() || st.isSymbolicLink?.()) return pool.run(() => call(files, 'unlink', path))
  const entries = await pool.run(() => readdir(files, path))
  walk.budget.left -= entries.length
  if (walk.budget.left < 0) throw new Error('Too many entries to delete: ' + path)
  const children = entries.map(entry => {
    const child = safeChildPath(path, entry.filename)
    if (!child) throw new Error('unsafe entry name in folder listing')
    return child
  })
  await mapBounded(children, SFTP_META_PARALLEL, child =>
    removeTree(files, child, pool, { depth: walk.depth + 1, budget: walk.budget }),
  )
  await pool.run(() => call(files, 'rmdir', path))
}

export async function removePaths(ctx: AppContext, connId: string, paths: string[]): Promise<void> {
  if (
    typeof connId !== 'string' ||
    !connId ||
    connId.length > 200 ||
    !Array.isArray(paths) ||
    paths.length > 1000 ||
    paths.some(path => typeof path !== 'string' || !path || path.length > 4096 || path.includes('\0'))
  )
    throw new Error('invalid_paths')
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
