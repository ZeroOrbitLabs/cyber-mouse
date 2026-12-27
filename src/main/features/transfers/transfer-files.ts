// The transfer engine: builds a job's plan, then copies it item by item. Finished items are skipped; the item that was
// in flight continues at the size already written when both ends can seek, if the source did not change; otherwise it
// is copied again from the start. A file that already exists at the target is handled as the user chooses
// (Transfers.conflict); folders are merged.
import { pipeline } from 'node:stream/promises'
import type { ConflictAction } from '@shared/transfers/types'
import type { FileAccess } from '../../core/connections'
import type { EndpointRef } from '../files/file-connections'
import type { Job, PlanItem } from './transfer-job'
import { assertNotSymlink, safeEntryName } from '../../core/safe-path'
import { creationMode, diskSide, safeMode, sftpSide, type Side, type SideInfo } from './transfer-sides'
import type { Transfers } from './transfers'

export { diskSide, sftpSide, type Side } from './transfer-sides'

export type Choice = { write: number } | { skip: true } | { rename: true }

const MAX_SCAN_DEPTH = 64
const MAX_SCAN_ENTRIES = 200000
/** a copy with no bytes moving for this long is aborted instead of hanging the queue */
const COPY_INACTIVITY_MS = 120000

interface Times {
  size?: number
  mtime?: number
}

/** SFTP dates have one-second precision */
const seconds = (ms: number | undefined) => Math.floor((ms || 0) / 1000)

/** What to do with a file whose target already exists, as the user chose. */
export function decide(action: ConflictAction | 'stop', src: Times, dst: Times, canResume: boolean): Choice {
  switch (action) {
    case 'overwrite':
      return { write: 0 }
    case 'newer':
      return !src.mtime || !dst.mtime || seconds(src.mtime) > seconds(dst.mtime) ? { write: 0 } : { skip: true }
    case 'size':
      return src.size !== dst.size ? { write: 0 } : { skip: true }
    case 'resume':
      return resumeChoice(src.size ?? 0, dst.size ?? 0, canResume)
    case 'rename':
      return { rename: true }
    default:
      return { skip: true }
  }
}

function resumeChoice(have: number, there: number, canResume: boolean): Choice {
  if (there === have) return { skip: true }
  return there < have && canResume ? { write: there } : { write: 0 }
}

/** "name (1).ext", "name (2).ext"… */
export function numbered(name: string, n: number, directory = false): string {
  const dot = directory ? -1 : name.lastIndexOf('.')
  return dot > 0 ? `${name.slice(0, dot)} (${n})${name.slice(dot)}` : `${name} (${n})`
}

/** the first name not used in the target folder */
export async function uniqueTarget(side: Side, target: string, directory = false): Promise<string> {
  if ((await side.linfo(target)) === null) return target
  const dir = side.parent(target)
  const name = side.name(target)
  for (let n = 1; n < 10000; n++) {
    const candidate = side.join(dir, numbered(name, n, directory))
    if ((await side.linfo(candidate)) === null) return candidate
  }
  throw new Error('No free name for ' + target)
}

/** the session of an endpoint ({ serverId, connId } → sftp, { disk: true } → null), reconnecting when needed */
export type ResolveSession = (ref: EndpointRef, job: Job) => Promise<FileAccess | null> | FileAccess | null

interface Run {
  job: Job
  src: Side
  dst: Side
  resuming: boolean
  /** folders this run created: nothing in them can clash, no need to look */
  created: Set<string>
}

export class TransferEngine {
  constructor(
    private readonly transfers: Transfers,
    private readonly resolve: ResolveSession,
  ) {}

  /** runs (or, when resuming, continues) a job */
  async runJob(job: Job, resuming: boolean): Promise<void> {
    const run: Run = {
      ...{ job, resuming, created: new Set<string>() },
      ...{ src: await this.sideOf(job.refs.src, job), dst: await this.sideOf(job.refs.dst, job) },
    }
    const plan = job.plan ?? (await this.makePlan(run))
    for (const item of plan) {
      if (item.done) continue
      this.transfers.check(job)
      await this.runItem(run, item)
    }
    // directory modes last, deepest first: a read-only source folder must not
    // lock the copy out of its own contents, and only folders this run created
    // are re-moded (a merged existing folder keeps the user's permissions)
    if (run.dst.chmod) {
      const dirs = plan.filter(item => item.directory && item.created)
      for (const dir of [...dirs].reverse()) {
        const mode = safeMode(dir.mode)
        if (mode !== undefined)
          await run.dst.chmod(dir.target, mode).catch(() => {
            this.warn(job, dir.target)
          })
      }
    }
    job.done = finishedBytes(job)
  }

  private async sideOf(ref: EndpointRef, job: Job): Promise<Side> {
    const session = await this.resolve(ref, job)
    return session ? sftpSide(session) : diskSide
  }

  /** the complete plan, made before writing; byte counts include nested folders */
  private async makePlan({ job, src, dst }: Run): Promise<PlanItem[]> {
    job.plan = []
    job.total = 0
    const budget = { left: MAX_SCAN_ENTRIES }
    for (const top of job.top ?? [])
      await this.scan({ src, dst, job }, top.source, top.target, { ancestors: new Set(), depth: 0, top: true, budget })
    job.scanned = true
    this.transfers.emit(job, true)
    return job.plan
  }

  private async scan(
    run: Pick<Run, 'src' | 'dst' | 'job'>,
    source: string,
    target: string,
    walk: { ancestors: Set<string>; depth: number; top: boolean; budget: { left: number } },
  ) {
    const { src, dst, job } = run
    this.transfers.check(job)
    if (walk.depth > MAX_SCAN_DEPTH) throw new Error('Folder nesting too deep to transfer: ' + source)
    if (--walk.budget.left < 0) throw new Error('Too many entries to transfer')
    const plan = job.plan as PlanItem[]
    const lst = await src.lstat(source)
    // a link inside a transferred folder is skipped (and counted as skipped in
    // the job view), never followed: a folder containing a link to ~/.ssh must
    // not upload its contents. A link the user picked directly is followed.
    if (lst.isLink && !walk.top) {
      plan.push({ source, target, size: 0, done: true, skipped: true })
      return
    }
    const st = lst.isLink ? await src.stat(source) : lst
    if (!st.isDirectory) {
      plan.push({ source, target, size: st.size, mtime: st.mtime, mode: st.mode })
      job.total += st.size
      return
    }
    const canonical = await src.real(source)
    if (walk.ancestors.has(canonical)) throw new Error('Directory symlink cycle: ' + source)
    const next = new Set([...walk.ancestors, canonical])
    plan.push({ source, target, directory: true, mode: st.mode })
    const names = await src.list(source)
    if (names.length > MAX_SCAN_ENTRIES) throw new Error('Too many entries to transfer')
    for (const name of names)
      await this.scan(run, src.join(source, name), dst.join(target, safeEntryName(name)), {
        ancestors: next,
        depth: walk.depth + 1,
        top: false,
        budget: walk.budget,
      })
  }

  private async runItem(run: Run, item: PlanItem): Promise<void> {
    const { dst, created } = run
    // synchronization: what was deleted locally goes on the server too
    if (item.op === 'delete') await dst.remove(item.target)
    else if (item.directory) {
      const there = await dst.linfo(item.target)
      if (there?.isLink) throw new Error(`Refusing to write through a symbolic link: ${item.target}`)
      if (dst === diskSide) await assertNotSymlink(item.target)
      if (there === null) {
        created.add(item.target)
        item.created = true
      }
      await dst.mkdir(item.target, there === null && item.mode !== undefined ? 0o700 : undefined)
    } else {
      const offset = await this.startOf(run, item)
      if (offset === null) return
      await this.copy(run, item, offset)
    }
    item.done = true
  }

  /** where the copy of a file starts; null when there is nothing to copy */
  private async startOf(run: Run, item: PlanItem): Promise<number | null> {
    if (run.resuming && item.started) return this.resumedOffset(run, item)
    if (run.created.has(run.dst.parent(item.target))) return 0
    const there = await run.dst.info(item.target)
    return there ? this.onConflict(run, item, there) : 0
  }

  private async resumedOffset({ src, dst }: Run, item: PlanItem): Promise<number | null> {
    const have = await dst.size(item.target)
    const now = await src.size(item.source)
    if (now !== item.size || have === null) return 0
    // it had completed just before the interruption
    if (have === item.size) {
      item.done = true
      return null
    }
    return have > 0 && have < item.size && src.canRead && dst.canWrite ? have : 0
  }

  private async onConflict({ job, src, dst }: Run, item: PlanItem, there: SideInfo): Promise<number | null> {
    const canResume = src.canRead && dst.canWrite
    const mine = { size: item.size, mtime: item.mtime }
    const action = await this.transfers.conflict(job, {
      ...{ name: src.name(item.source), path: item.target, source: mine },
      ...{ target: { size: there.size, mtime: there.mtime }, directory: there.isDirectory, canResume },
    })
    if (action === 'cancel') this.transfers.cancel(job.id)
    this.transfers.check(job)
    const choice = decide(action, mine, there, canResume)
    if ('skip' in choice) {
      Object.assign(item, { done: true, skipped: true })
      job.done = finishedBytes(job)
      this.transfers.emit(job)
      return null
    }
    if ('rename' in choice) {
      item.target = await uniqueTarget(dst, item.target)
      return 0
    }
    return choice.write
  }

  private warn(job: Job, target: string): void {
    this.transfers.warn(job, target)
  }

  private async copy({ job, src, dst }: Run, item: PlanItem, offset: number): Promise<void> {
    if (dst === diskSide) await assertNotSymlink(item.target)
    const there = await dst.linfo(item.target)
    if (there?.isLink) throw new Error(`Refusing to write through a symbolic link: ${item.target}`)
    // the source mode wins, also when overwriting: a copy carries its permissions with it
    const mode = safeMode(item.mode)
    // an existing broader-mode target is restricted before any byte lands in it;
    // a new file is created owner-only and widened to the source mode at the end
    if (there && mode !== undefined && dst.chmod)
      await dst.chmod(item.target, creationMode(mode) as number).catch(() => {
        this.warn(job, item.target)
      })
    item.started = true
    job.name = src.name(item.source)
    job.done = finishedBytes(job) + offset
    const reader = src.read(item.source, offset)
    const writer = dst.write(item.target, offset, creationMode(mode))
    job.stream = writer
    let timer: NodeJS.Timeout | undefined
    let stall: (error: Error) => void = () => {}
    const stalled = new Promise<never>((_resolve, reject) => (stall = reject))
    const arm = (ms: number = COPY_INACTIVITY_MS): void => {
      if (timer) clearTimeout(timer)
      timer = setTimeout(
        () => {
          const error = new Error('Transfer stalled: no data received')
          reader.destroy(error)
          writer.destroy(error)
          // destroying an ssh2 stream waits for a CLOSE reply that may never come;
          // the race settles the copy regardless
          stall(error)
        },
        Math.min(ms, 2147483647),
      )
      timer.unref?.()
    }
    arm()
    reader.on('data', (chunk: Buffer) => {
      arm()
      job.done += chunk.length
      this.transfers.emit(job)
    })
    // a staged writer uploads only after the reader ends; give that phase a
    // size-scaled deadline instead of the inactivity one
    reader.on('end', () => {
      if ((writer as { staged?: boolean }).staged) arm(COPY_INACTIVITY_MS + ((item.size ?? 0) / 65536) * 1000)
    })
    try {
      await Promise.race([pipeline(reader, writer), stalled])
    } finally {
      if (timer) clearTimeout(timer)
      job.stream = null
    }
    if (mode !== undefined && dst.chmod)
      await dst.chmod(item.target, mode).catch(() => {
        this.warn(job, item.target)
      })
    if (item.sync) await keepSyncState(dst, item)
  }
}

/** synchronization: the date is carried over and what the server now has is remembered for the next comparison */
async function keepSyncState(dst: Side, item: PlanItem): Promise<void> {
  if (dst.setTime && item.mtime) await dst.setTime(item.target, item.mtime).catch(() => {})
  const there = await dst.info(item.target)
  if (there) item.after = { size: there.size, mtime: there.mtime }
}

function finishedBytes(job: Job): number {
  return (job.plan ?? []).reduce((n, item) => n + (item.done && !item.directory ? item.size || 0 : 0), 0)
}
