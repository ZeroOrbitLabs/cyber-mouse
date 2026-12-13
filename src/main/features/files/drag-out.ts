// Dragging files to the Finder / Explorer: a native drag needs local files, so they are first downloaded into a
// temporary cache (capped in size), then the drag starts.
import fs from 'node:fs'
import os from 'node:os'
import path, { posix } from 'node:path'
import { nativeImage } from 'electron'
import type { AppContext } from '../../core/app-context'
import type { FileAccess } from '../../core/connections'
import { handle, listen } from '../../core/ipc'
import * as paths from '../../core/paths'
import { safeEntryName } from '../../core/safe-path'
import { call } from '../../core/shell'
import {
  BoundedPool,
  mapBounded,
  readdir,
  safeChildPath,
  SFTP_META_PARALLEL,
  SFTP_TRANSFER_PARALLEL,
  stat,
} from './sftp'

const MAX_BYTES = 300 * 1024 * 1024
/** a folder link pointing at an ancestor must not recurse forever (empty folders spend no budget) */
const MAX_DEPTH = 64

/** Metadata pipelining and whole-file downloads are capped separately, across every dragged item. */
interface Pools {
  meta: BoundedPool
  transfer: BoundedPool
}

/** one dragged item: its connection, its remaining size budget and the pools it shares with its siblings */
interface DragJob {
  files: FileAccess
  budget: { left: number }
  pools: Pools
}

export class DragCache {
  private root: string | undefined
  /** "connection:path:mtime:size" -> local copy */
  private readonly copies = new Map<string, string>()

  constructor(private readonly ctx: AppContext) {}

  async prepare(connId: string, remotePaths: string[]): Promise<string[]> {
    const files = this.ctx.connections.files(connId)
    const local = this.ctx.connections.get(connId)?.local
    if (local) return remotePaths.map(p => local.nativePath(p)) // already on this computer
    const pools: Pools = {
      meta: new BoundedPool(SFTP_META_PARALLEL),
      transfer: new BoundedPool(SFTP_TRANSFER_PARALLEL),
    }
    // each dragged item may weigh up to the cap; the same item dragged twice is downloaded once
    const unique = [...new Set(remotePaths)]
    const prepared = await mapBounded(unique, SFTP_TRANSFER_PARALLEL, remote =>
      this.copyOf({ files, budget: { left: MAX_BYTES }, pools }, connId, remote),
    )
    const byRemote = new Map(unique.map((remote, index) => [remote, prepared[index] as string]))
    return remotePaths.map(remote => byRemote.get(remote) as string)
  }

  /** Removes the cache at quit. */
  clear(): void {
    if (this.root) fs.rmSync(this.root, { recursive: true, force: true })
  }

  private async copyOf(job: DragJob, connId: string, remote: string): Promise<string> {
    const st = await job.pools.meta.run(() => stat(job.files, remote))
    const key = `${connId}:${remote}:${String(st.mtime)}:${st.size}`
    const cached = this.copies.get(key)
    if (cached && fs.existsSync(cached)) return cached
    this.root ??= fs.mkdtempSync(path.join(os.tmpdir(), 'cyberdog-drag-'))
    const local = path.join(fs.mkdtempSync(path.join(this.root, 'd-')), safeEntryName(posix.basename(remote)))
    await this.download(job, remote, local)
    this.copies.set(key, local)
    return local
  }

  private async download(job: DragJob, remote: string, local: string, depth = 0): Promise<void> {
    if (depth > MAX_DEPTH) throw new Error('folder nesting too deep to drag out')
    const { files, budget, pools } = job
    const st = await pools.meta.run(() => stat(files, remote))
    if (!st.isDirectory()) {
      // reserved synchronously, so parallel siblings cannot each spend the same remaining budget
      budget.left -= st.size
      if (budget.left < 0) throw new Error(this.ctx.t('err.drag_too_big', { size: '300 MB' }))
      return pools.transfer.run(() => call(files, 'fastGet', remote, local))
    }
    fs.mkdirSync(local, { recursive: true })
    const children = (await pools.meta.run(() => readdir(files, remote))).map(entry => {
      const child = safeChildPath(remote, entry.filename)
      if (!child) throw new Error('unsafe entry name in folder listing')
      return { remote: child, local: path.join(local, safeEntryName(entry.filename)) }
    })
    await mapBounded(children, SFTP_META_PARALLEL, child => this.download(job, child.remote, child.local, depth + 1))
  }
}

export function registerDragOut(ctx: AppContext): DragCache {
  const cache = new DragCache(ctx)
  handle('drag:prepare', (connId, remotePaths) => cache.prepare(connId, remotePaths))
  listen('drag:start', (event, files) => {
    const icon = nativeImage.createFromPath(paths.resource('drag.png'))
    event.sender.startDrag({ file: files[0] ?? '', files, icon })
  })
  return cache
}
