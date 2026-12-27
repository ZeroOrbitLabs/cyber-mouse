// Live logs (journalctl, a file, a Docker container, a Kubernetes pod) and the favorite searches.
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import type { LogFavorite, LogLine, LogSpec } from '@shared/ops/types'
import * as kubeModel from '../../../shared/kube/kube'
import * as logFormat from '../../../shared/logs/logs'
import type { AppContext } from '../../core/app-context'
import { quarantineFile, writeFileAtomicSync } from '../../core/atomic-file'
import { handle } from '../../core/ipc'
import { isItemId, readSealedTextInfo, sealText, type CodecSource } from '../../core/json-store'
import type { SealedStoreRegistry } from '../../core/sealed-stores'
import { sudoOf } from '../../core/privilege'
import { quote, type CommandStream } from '../../core/shell'
import { DOCKER_ID } from '../docker/docker-cli'
import { kubeBin, type Shell } from '../kube/kubectl'

const UNIT_NAME = /^[\w@:.\\-]+$/
const TAIL = '300'
/** lines are sent in batches, at most every FLUSH_MS, the last MAX_BATCH of them */
const FLUSH_MS = 120
const MAX_BATCH = 2000

type Spec = LogSpec & { kind: string; pid?: number; unit?: string; path?: string; id?: string; sudo?: boolean }

function journalArgs(spec: Spec): string[] {
  if (spec.pid != null && (!Number.isSafeInteger(spec.pid) || spec.pid <= 0)) throw new Error('invalid pid')
  if (spec.unit && !UNIT_NAME.test(spec.unit)) throw new Error('invalid unit')
  const unit = spec.unit ? ['-u', spec.unit] : []
  const pid = spec.pid ? ['_PID=' + spec.pid] : []
  return ['journalctl', '-f', '-n', TAIL, '-o', 'json', '--no-pager', ...unit, ...pid]
}

function commandOf(spec: Spec): string[] {
  if (spec.kind === 'journal') return journalArgs(spec)
  if (spec.kind === 'file') {
    if (typeof spec.path !== 'string' || !spec.path.startsWith('/')) throw new Error('invalid path')
    return ['tail', '-n', TAIL, '-F', spec.path]
  }
  if (spec.kind === 'docker') {
    if (!DOCKER_ID.test(spec.id ?? '')) throw new Error('invalid id')
    return ['docker', 'logs', '-f', '--tail', TAIL, spec.id ?? '']
  }
  if (spec.kind === 'kube') return kubeModel.logArgs(spec)
  throw new Error('invalid source')
}

class LogStreams {
  private readonly streams = new Map<string, CommandStream>()

  constructor(private readonly ctx: AppContext) {}

  async start(connection: Shell, spec: Spec): Promise<string> {
    const args = commandOf(spec)
    const privileged =
      spec.sudo || (spec.kind === 'docker' && connection.dockerSudo) || (spec.kind === 'kube' && connection.kubeSudo)
    const sudo = privileged ? sudoOf(connection) : undefined
    const bin = spec.kind === 'kube' ? (await kubeBin(connection, this.ctx.t)) + ' ' : ''
    const command = `exec ${sudo ? sudo.prefix + ' ' : ''}${bin}${args.map(quote).join(' ')}`
    const stream = await new Promise<CommandStream>((resolve, reject) =>
      connection.client.exec(command, (error, opened) => (error ? reject(error) : resolve(opened))),
    )
    if (sudo?.input) stream.write(sudo.input)
    const id = crypto.randomUUID()
    this.streams.set(id, stream)
    this.forward(id, stream, spec.kind)
    return id
  }

  stop(id: string): void {
    const stream = this.streams.get(id)
    if (!stream) return
    this.streams.delete(id)
    try {
      stream.signal?.('TERM')
    } catch {
      // the server may not support signals
    }
    stream.close()
  }

  /** Splits each channel into lines, sent to the window in batches. */
  private forward(id: string, stream: CommandStream, kind: string): void {
    const { window } = this.ctx
    let pending: LogLine[] = []
    let timer: NodeJS.Timeout | undefined
    const flush = () => {
      timer = undefined
      if (pending.length) window.send('log:data', id, pending.slice(-MAX_BATCH))
      pending = []
    }
    const splitter = (isError: boolean) => {
      let buffer = ''
      return (chunk: string) => {
        buffer += chunk
        const parts = buffer.split('\n')
        buffer = parts.pop() ?? ''
        for (const line of parts)
          if (line.trim()) pending.push(logFormat.normalize(kind, line.replace(/\r$/, ''), isError) as LogLine)
        timer ??= setTimeout(flush, FLUSH_MS)
      }
    }
    stream.setEncoding('utf8')
    stream.on('data', splitter(false))
    stream.stderr.setEncoding('utf8')
    stream.stderr.on('data', splitter(true))
    stream.on('close', code => {
      clearTimeout(timer)
      flush()
      this.streams.delete(id)
      window.send('log:end', id, code)
    })
  }
}

function parseFavorites(text: string): LogFavorite[] {
  const parsed: unknown = JSON.parse(text)
  if (!Array.isArray(parsed) || parsed.some(f => !f || typeof f !== 'object')) throw new Error('invalid shape')
  const items = parsed as LogFavorite[]
  for (const item of items) if (!isItemId(item.id)) item.id = crypto.randomUUID()
  return items
}

function validateFavoriteSource(source: LogFavorite['source'] | string): void {
  if (source === undefined) return
  // legacy favorites carried the source key as a plain string
  if (typeof source === 'string') {
    if (source.length > 200) throw new Error('invalid favorite')
    return
  }
  if (!source || typeof source !== 'object' || Array.isArray(source)) throw new Error('invalid favorite')
  for (const field of ['key', 'unit', 'path'] as const) {
    const value = source[field]
    if (value !== undefined && (typeof value !== 'string' || value.length > 4096)) throw new Error('invalid favorite')
  }
}

function validateOptionalText(value: unknown): void {
  if (value !== undefined && typeof value !== 'string') throw new Error('invalid favorite')
}

function validateLevel(level: string | undefined): void {
  if (level !== undefined && !['all', 'info', 'warn', 'error'].includes(level)) throw new Error('invalid favorite')
}

function favoriteSource(source: LogFavorite['source'] | string): LogFavorite['source'] {
  if (typeof source === 'string') return { key: source }
  if (!source) return undefined
  return { key: source.key, unit: source.unit, path: source.path }
}

function validateFavorite(favorite: Partial<LogFavorite>): string {
  if (!favorite || typeof favorite !== 'object' || Array.isArray(favorite)) throw new Error('invalid favorite')
  for (const value of [favorite.name, favorite.text, favorite.level]) validateOptionalText(value)
  validateLevel(favorite.level)
  validateFavoriteSource(favorite.source)
  const text = String(favorite.text || '')
  const tooLong =
    text.length > 2000 || String(favorite.name || '').length > 200 || String(favorite.level || '').length > 50
  if (tooLong) throw new Error('favorite search too long')
  return text
}

/** Favorite searches: one sealed, atomically written JSON file in the configuration folder. */
export class LogFavorites {
  private items: LogFavorite[] = []
  /** the file could not be read: it is preserved and saving is refused */
  loadError: Error | null = null

  private readonly trial: boolean
  private readonly isCustom: () => boolean

  constructor(
    private readonly root: () => string,
    private readonly codec?: CodecSource,
    private readonly registry?: SealedStoreRegistry,
    options: { trial?: boolean; isCustom?: () => boolean } = {},
  ) {
    this.trial = options.trial ?? false
    this.isCustom = options.isCustom ?? (() => false)
  }

  private get file(): string {
    return path.join(this.root(), 'log-favorites.json')
  }

  load(): void {
    this.loadError = null
    if (!fs.existsSync(this.file)) {
      this.items = []
      return
    }
    try {
      const { text, sealed } = readSealedTextInfo(
        this.file,
        this.codec,
        'log-favorites.json',
        (!this.isCustom() && this.registry?.allowsPlaintext('log-favorites')) ?? false,
      )
      this.items = parseFavorites(text)
      if (!sealed && this.codec?.() && !this.trial) {
        this.save()
        this.registry?.markMigrated('log-favorites')
      }
    } catch (error) {
      this.items = []
      this.loadError = new Error(
        `Log favorites file is corrupt or unreadable and was preserved untouched: ${this.file} (${(error as Error).message})`,
      )
      console.error(this.loadError.message)
    }
  }

  list(): LogFavorite[] {
    if (this.loadError) throw this.loadError
    return this.items
  }

  add(favorite: Partial<LogFavorite>): LogFavorite[] {
    if (this.loadError) throw this.loadError
    const text = validateFavorite(favorite)
    if (this.items.length >= 500) throw new Error('too many favorite searches')
    const before = this.items
    this.items = [
      ...before,
      {
        id: crypto.randomUUID(),
        name: String(favorite.name || favorite.text || 'Log').slice(0, 60),
        source: favoriteSource(favorite.source),
        text,
        level: favorite.level || 'all',
      } as LogFavorite,
    ]
    try {
      return this.save()
    } catch (error) {
      this.items = before
      throw error
    }
  }

  remove(id: string): LogFavorite[] {
    if (this.loadError) throw this.loadError
    const before = this.items
    this.items = this.items.filter(f => f.id !== id)
    try {
      return this.save()
    } catch (error) {
      this.items = before
      throw error
    }
  }

  /** Replaces all favorites (encrypted-backup import). */
  replaceAll(items: LogFavorite[]): void {
    if (this.loadError && fs.existsSync(this.file)) {
      const quarantined = quarantineFile(this.file)
      console.error(`Unreadable log favorites preserved at ${quarantined} before restore`)
    }
    const before = this.items
    this.items = items
    this.loadError = null
    try {
      this.save()
      if (this.codec?.()) this.registry?.markMigrated('log-favorites')
    } catch (error) {
      this.items = before
      throw error
    }
  }

  private save(): LogFavorite[] {
    writeFileAtomicSync(this.file, sealText(JSON.stringify(this.items, null, 2), this.codec, 'log-favorites.json'))
    return this.items
  }
}

export function registerLogs(ctx: AppContext): LogFavorites {
  const streams = new LogStreams(ctx)
  const favorites = ctx.logFavorites
  handle('log:start', (connId, spec) => streams.start(ctx.connections.shell(connId), spec as Spec))
  handle('log:stop', id => streams.stop(id))
  handle('favs:list', () => favorites.list())
  handle('favs:save', favorite => favorites.add(favorite))
  handle('favs:delete', id => favorites.remove(id))
  return favorites
}
