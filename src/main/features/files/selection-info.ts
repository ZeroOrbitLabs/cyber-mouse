// Properties of a selection (sizes, link targets) and permissions applied to a whole folder.
import type { ChmodScope, SelectionInfo } from '@shared/files/types'
import type { AppContext } from '../../core/app-context'
import type { FileAccess } from '../../core/connections'
import { handle } from '../../core/ipc'
import { call, exec, quote } from '../../core/shell'
import { invalidateFolder, invalidateParentOf } from './folder-cache'
import * as permissions from './permissions'
import {
  BoundedPool,
  fileType,
  lstat,
  mapBounded,
  MAX_TREE_DEPTH,
  MAX_TREE_ENTRIES,
  readdir,
  safeChildPath,
  SFTP_META_PARALLEL,
  S_IFDIR,
  S_IFLNK,
  stat,
} from './sftp'

/** The walk stops there and reports a partial total. */
const MAX_ENTRIES = 200000
const MAX_MS = 30000

class SizeWalk {
  readonly info: SelectionInfo = { size: 0, files: 0, dirs: 0, partial: false, links: {} }
  private readonly started = Date.now()

  constructor(private readonly files: FileAccess) {}

  /** The selected items themselves, stat'ed in parallel; returns the folders to walk, in selection order. */
  async top(paths: string[]): Promise<string[]> {
    const folders = await mapBounded(paths, SFTP_META_PARALLEL, async path => {
      const st = await lstat(this.files, path)
      if (fileType(st.mode) === S_IFLNK || st.isSymbolicLink?.()) {
        this.info.links[path] = this.files.readlink
          ? await call<string>(this.files, 'readlink', path).catch(() => '')
          : ''
        this.info.files++
        return null
      }
      if (st.isDirectory()) return path
      this.add(st.size)
      return null
    })
    return folders.filter((folder): folder is string => folder !== null)
  }

  /** Folders are walked a level at a time, readdir pipelined across the level instead of one folder at a time. */
  async walk(folders: string[]): Promise<void> {
    let level = folders
    for (let depth = 0; level.length && !this.info.partial; depth++) {
      if (depth > MAX_TREE_DEPTH) {
        this.info.partial = true
        break
      }
      const next: string[] = []
      await mapBounded(level, SFTP_META_PARALLEL, dir => this.readLevel(dir, next))
      level = next
    }
  }

  private add(size: number | undefined): void {
    this.info.files++
    this.info.size += size || 0
  }

  private exhausted(): boolean {
    const { files, dirs } = this.info
    if (files + dirs > MAX_ENTRIES || Date.now() - this.started > MAX_MS) this.info.partial = true
    return this.info.partial
  }

  private async readLevel(dir: string, next: string[]): Promise<void> {
    if (this.exhausted()) return
    try {
      const entries = await readdir(this.files, dir)
      if (entries.length > MAX_TREE_ENTRIES) this.info.partial = true
      for (const entry of entries.slice(0, MAX_TREE_ENTRIES)) {
        const child = safeChildPath(dir, entry.filename)
        if (!child) {
          this.info.partial = true
        } else if (fileType(entry.attrs.mode) !== S_IFDIR) {
          this.add(entry.attrs.size)
        } else {
          this.info.dirs++
          next.push(child)
        }
      }
    } catch {
      this.info.partial = true
    }
  }
}

export async function selectionInfo(files: FileAccess, paths: string[]): Promise<SelectionInfo> {
  const walk = new SizeWalk(files)
  await walk.walk(await walk.top(paths))
  return walk.info
}

const skips = (scope: ChmodScope, isDir: boolean): boolean => (scope === 'files' ? isDir : scope === 'dirs' && !isDir)

/** Elsewhere than over SSH, the tree is walked; symbolic links are left alone. */
interface ChmodRequest {
  mode: string
  scope: ChmodScope
  owner: number | null
}

export async function chmodTree(files: FileAccess, root: string, { mode, scope, owner }: ChmodRequest) {
  // one pool for the whole tree: siblings apply in parallel, the total in flight stays bounded
  const pool = new BoundedPool(SFTP_META_PARALLEL)
  const apply = (path: string, isDir: boolean): Promise<void> =>
    pool.run(async () => {
      if (skips(scope, isDir)) return
      if (owner != null) await call(files, 'chown', path, owner, (await stat(files, path)).gid)
      await call(files, 'chmod', path, parseInt(mode, 8))
    })
  // a mode granting the owner read+execute is applied before listing, so an unreadable folder can be
  // repaired; any other mode is applied after the children, so it cannot lock the walk out of them
  const repairFirst = ((parseInt(mode, 8) >> 6) & 0o5) === 0o5
  const budget = { left: MAX_TREE_ENTRIES }
  const walk = async (dir: string, depth: number): Promise<void> => {
    if (depth > MAX_TREE_DEPTH) throw new Error('Folder nesting too deep: ' + dir)
    // never chmod through a link: the root or a folder swapped for a link
    // mid-walk would re-mode the target tree instead
    if (typeof files.lstat === 'function') {
      const st = await pool.run(() => lstat(files, dir))
      if (fileType(st.mode) === S_IFLNK || st.isSymbolicLink?.())
        throw new Error('Refusing to change permissions through a symbolic link: ' + dir)
    }
    if (repairFirst) await apply(dir, true)
    const entries = await pool.run(() => readdir(files, dir))
    budget.left -= entries.length
    if (budget.left < 0) throw new Error('Too many entries: ' + dir)
    const children = entries.map(entry => {
      const child = safeChildPath(dir, entry.filename)
      if (!child) throw new Error('unsafe entry name in folder listing')
      return { path: child, type: fileType(entry.attrs.mode) }
    })
    await mapBounded(children, SFTP_META_PARALLEL, async child => {
      if (child.type === S_IFDIR) await walk(child.path, depth + 1)
      else if (child.type !== S_IFLNK) await apply(child.path, false)
    })
    if (!repairFirst) await apply(dir, true)
  }
  await walk(root, 0)
}

const FIND_TYPES: Record<ChmodScope, string> = { files: '-type f', dirs: '-type d', all: '! -type l' }

export function registerSelectionInfo(ctx: AppContext): void {
  const { connections, t } = ctx
  handle('files:info', (connId, paths) => selectionInfo(connections.files(connId), paths))
  // everything below a folder, only the files or only the folders; owner: a uid to apply too, or null
  // eslint-disable-next-line max-params -- the signature of the IPC contract
  handle('files:chmod-recursive', async (connId, root, mode, scope, owner) => {
    if (!permissions.validMode(mode) || !['all', 'files', 'dirs'].includes(scope)) throw new Error(t('err.permissions'))
    if (owner != null && !permissions.validUid(owner)) throw new Error('invalid')
    const files = connections.files(connId)
    try {
      const client = connections.get(connId)?.client
      if (!client) return await chmodTree(files, root, { mode, scope, owner })
      // over SSH it is one `find`, which bypasses the file-access wrapper: drop the listings by hand below
      const type = FIND_TYPES[scope]
      const steps = [`find ${quote(root)} ${type} -exec chmod ${mode} {} +`]
      if (owner != null) steps.unshift(`find ${quote(root)} ${type} -exec chown ${owner} {} +`)
      const result = await exec(client, steps.join(' && '), { timeout: 300000 })
      if (result.code !== 0) throw new Error(result.out.trim().split('\n').slice(-2).join(' ') || `exit ${result.code}`)
    } finally {
      invalidateParentOf(files, root)
      invalidateFolder(files, root, true)
    }
  })
}
