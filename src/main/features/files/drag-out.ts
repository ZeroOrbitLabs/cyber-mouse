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
import {
  BoundedPool,
  downloadCapped,
  lstat,
  mapBounded,
  readdir,
  safeChildPath,
  SFTP_META_PARALLEL,
  SFTP_TRANSFER_PARALLEL,
  stat,
} from './sftp'

const MAX_BYTES = 300 * 1024 * 1024
/** how long a prepared drag stays startable */
const PREPARED_TTL_MS = 5 * 60 * 1000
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
  /** actual bytes downloaded across the whole item, however the server announced sizes */
  actual: { left: number }
  entries: { left: number }
  skippedLinks: number
  pools: Pools
}

export class DragCache {
  private root: string | undefined
  /** "connection:path:mtime:size" -> local copy */
  private readonly copies = new Map<string, string>()
  /** local paths handed out by prepare, with expiry: drag:start accepts only these */
  private readonly prepared = new Map<string, number>()

  constructor(private readonly ctx: AppContext) {}

  async prepare(connId: string, remotePaths: string[]): Promise<string[]> {
    const files = this.ctx.connections.files(connId)
    const local = this.ctx.connections.get(connId)?.local
    if (local) return this.remember(remotePaths.map(p => local.nativePath(p))) // already on this computer
    const pools: Pools = {
      meta: new BoundedPool(SFTP_META_PARALLEL),
      transfer: new BoundedPool(SFTP_TRANSFER_PARALLEL),
    }
    // each dragged item may weigh up to the cap; the same item dragged twice is downloaded once
    const unique = [...new Set(remotePaths)]
    const jobs: DragJob[] = []
    const prepared = await mapBounded(unique, SFTP_TRANSFER_PARALLEL, remote => {
      const job: DragJob = {
        files,
        budget: { left: MAX_BYTES },
        actual: { left: MAX_BYTES },
        entries: { left: 200000 },
        skippedLinks: 0,
        pools,
      }
      jobs.push(job)
      return this.copyOf(job, connId, remote)
    })
    const skipped = jobs.reduce((n, job) => n + job.skippedLinks, 0)
    if (skipped) this.ctx.window?.send('toast', this.ctx.t('drag.links_skipped', { count: skipped }), true)
    const byRemote = new Map(unique.map((remote, index) => [remote, prepared[index] as string]))
    return this.remember(remotePaths.map(remote => byRemote.get(remote) as string))
  }

  private remember(paths: string[]): string[] {
    const now = Date.now()
    for (const [path, expires] of this.prepared) if (expires <= now) this.prepared.delete(path)
    for (const path of paths) this.prepared.set(path, now + PREPARED_TTL_MS)
    return paths
  }

  /** drag:start may only drag what prepare just handed out, never an arbitrary local path */
  isPrepared(files: unknown): files is string[] {
    if (!Array.isArray(files) || !files.length) return false
    const now = Date.now()
    return files.every(file => typeof file === 'string' && (this.prepared.get(file) ?? 0) > now && fs.existsSync(file))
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
    const { files, pools } = job
    const lst = await pools.meta
      .run(() => lstat(files, remote))
      .catch(error => {
        if (depth > 0) throw error
        return null
      })
    // a link inside a dragged folder is skipped, never followed (it could point
    // at ~/.ssh); the item the user dragged directly may be a link
    if (depth > 0 && lst?.isSymbolicLink?.()) {
      job.skippedLinks++
      return
    }
    const st = lst && !lst.isSymbolicLink?.() ? lst : await pools.meta.run(() => stat(files, remote))
    if (!st.isDirectory()) return this.downloadFile(job, remote, local, st)
    fs.mkdirSync(local, { recursive: true })
    const children = await this.childrenOf(job, remote, local)
    await mapBounded(children, SFTP_META_PARALLEL, child => this.download(job, child.remote, child.local, depth + 1))
  }

  private async childrenOf(
    job: DragJob,
    remote: string,
    local: string,
  ): Promise<Array<{ remote: string; local: string }>> {
    const entries = await job.pools.meta.run(() => readdir(job.files, remote))
    job.entries.left -= entries.length
    if (job.entries.left < 0) throw new Error('too many entries to drag out')
    return entries.map(entry => {
      const child = safeChildPath(remote, entry.filename)
      if (!child) throw new Error('unsafe entry name in folder listing')
      return { remote: child, local: path.join(local, safeEntryName(entry.filename)) }
    })
  }

  private downloadFile(job: DragJob, remote: string, local: string, st: { size: number; mode: number }): Promise<void> {
    const { files, budget, pools } = job
    // reserved synchronously, so parallel siblings cannot each spend the same remaining budget;
    // the byte cap is enforced on the stream too, not just on the announced size
    const allowed = budget.left
    budget.left -= st.size
    if (budget.left < 0) throw new Error(this.ctx.t('err.drag_too_big', { size: '300 MB' }))
    return pools.transfer.run(async () => {
      await downloadCapped(files, remote, local, { maxBytes: allowed, mode: 0o600, shared: job.actual })
      const mode = st.mode & 0o777
      if (mode) await fs.promises.chmod(local, mode).catch(() => {})
    })
  }
}

export function registerDragOut(ctx: AppContext): DragCache {
  const cache = new DragCache(ctx)
  handle('drag:prepare', (connId, remotePaths) => cache.prepare(connId, remotePaths))
  listen('drag:start', (event, files) => {
    if (!cache.isPrepared(files)) return
    const icon = nativeImage.createFromPath(paths.resource('drag.png'))
    event.sender.startDrag({ file: files[0] ?? '', files, icon })
  })
  return cache
}
