// The explorer's file operations on a connection: listing, creating, renaming, permissions.
import type { DirectoryListing, FileAttributes, FileEntry, Ownership, SystemUser } from '@shared/files/types'
import type { AppContext } from '../../core/app-context'
import type { FileAccess } from '../../core/connections'
import { handle } from '../../core/ipc'
import { call, exec } from '../../core/shell'
import * as sftpNavigation from '../storage/sftp-navigation'
import { folderCacheFor, invalidateFolder, invalidateParentOf } from './folder-cache'
import * as permissions from './permissions'
import {
  exists,
  fileType,
  isDirectory,
  mapBounded,
  readdir,
  safeChildPath,
  SFTP_META_PARALLEL,
  S_IFDIR,
  S_IFLNK,
  stat,
  type DirEntry,
} from './sftp'

async function entryOf(files: FileAccess, dir: string, item: DirEntry): Promise<FileEntry> {
  const a = item.attrs
  const isLink = fileType(a.mode) === S_IFLNK
  const child = safeChildPath(dir, item.filename)
  // a link is shown as a folder when it leads to one; an entry name that is not a plain name is never followed
  const isDir = isLink && child ? await isDirectory(files, child) : fileType(a.mode) === S_IFDIR
  const columns = item.longname.split(/\s+/)
  return {
    name: item.filename,
    size: a.size,
    mtime: a.mtime * 1000,
    mode: a.mode & 0o7777,
    uid: a.uid,
    gid: a.gid,
    owner: columns[2] ?? a.uid,
    group: columns[3] ?? a.gid,
    isDir,
    isLink,
  }
}

/** A folder's entries; a path naming a file lists its folder and selects it. */
export async function listDirectory(files: FileAccess, dir: string | null, known: boolean): Promise<DirectoryListing> {
  const resolved = await sftpNavigation.resolveDirectory(
    files as unknown as sftpNavigation.Navigable,
    dir ?? '.',
    known,
  )
  // symlink targets are stat'ed in parallel, bounded: a folder of thousands of links must not fan out freely
  const entries = await folderCacheFor(files).load(resolved.path, async () =>
    mapBounded(await readdir(files, resolved.path), SFTP_META_PARALLEL, item => entryOf(files, resolved.path, item)),
  )
  return { path: resolved.path, entries, selected: resolved.selected ?? undefined }
}

async function ownership(ctx: AppContext, connId: string, file: string): Promise<Ownership> {
  const attrs = await stat(ctx.connections.files(connId), file)
  let users: SystemUser[] = []
  try {
    const result = await exec(ctx.connections.shell(connId).client, 'getent passwd 2>/dev/null || cat /etc/passwd', {
      timeout: 10000,
    })
    if (result.code === 0) users = permissions.parseUsers(result.out) as SystemUser[]
  } catch {
    // no shell (storage back-end): the owner is shown as a number
  }
  return { uid: attrs.uid, gid: attrs.gid, mode: attrs.mode & 0o7777, users }
}

/**
 * Never overwrite at the destination, whatever the server's rename does; a
 * broken symlink there still occupies the name. A case-only rename on a
 * case-insensitive filesystem finds the source itself, so it is refused only
 * when the parent listing holds an entry with exactly the new name.
 */
export async function renameTargetTaken(files: FileAccess, from: string, to: string): Promise<boolean> {
  if (from === to || !(await exists(files, to))) return false
  if (from.toLowerCase() !== to.toLowerCase()) return true
  const parent = to.slice(0, to.lastIndexOf('/')) || '/'
  const name = to.split('/').pop() ?? to
  const entries = await readdir(files, parent).catch(() => null)
  return !entries || entries.some(entry => entry.filename === name)
}

export function registerBrowsing(ctx: AppContext): void {
  const { connections, t } = ctx
  const files = (connId: string) => connections.files(connId)
  handle('sftp:list', (connId, dir, known) => listDirectory(files(connId), dir, !!known))
  // the mutations below also drop the cached listing here, for a file access that never went through the
  // wrapper in folder-cache.ts; through the wrapper this is a harmless second drop
  handle('sftp:mkdir', async (connId, path) => {
    await call(files(connId), 'mkdir', path)
    invalidateParentOf(files(connId), path)
  })
  // flag wx: never overwrite an existing file
  handle('sftp:touch', async (connId, path) => {
    await call(files(connId), 'writeFile', path, '', { flag: 'wx' })
    invalidateParentOf(files(connId), path)
  })
  handle('sftp:rename', async (connId, from, to) => {
    if (await renameTargetTaken(files(connId), from, to))
      throw new Error(t('err.exists', { names: to.split('/').pop() ?? to }))
    if (from !== to) await call(files(connId), 'rename', from, to)
    for (const path of [from, to]) {
      invalidateParentOf(files(connId), path)
      invalidateFolder(files(connId), path, true)
    }
  })
  handle('sftp:ownership', (connId, file) => ownership(ctx, connId, file))
  handle('sftp:attributes', async (connId, file, attrs) => {
    try {
      await permissions.applyAttributes(files(connId), file, attrs as Required<FileAttributes>)
    } catch (error) {
      const failure = error as Error & { ownerChanged?: boolean }
      if (failure.ownerChanged) throw new Error(t('perm.partial', { error: failure.message }), { cause: error })
      throw error
    } finally {
      invalidateParentOf(files(connId), file)
    }
  })
  handle('files:symlink', async (connId, target, link) => {
    const access = files(connId)
    if (!access.symlink) throw new Error('unsupported')
    if (typeof target !== 'string' || !target || typeof link !== 'string' || !link) throw new Error('invalid')
    await call(access, 'symlink', target, link)
    invalidateParentOf(access, link)
  })
}
