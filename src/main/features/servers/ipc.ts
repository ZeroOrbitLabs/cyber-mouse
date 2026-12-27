// Servers, groups and saved paths: the lists of the sidebar and of the explorer's bookmarks.
// Every mutation works on a copy and replaces the live list only after a
// successful persist (ConfigState.replaceList), so failures cannot leave
// half-edited state in memory. Deleting a server also removes its orphaned
// database logins, sync pairs and launch preferences — never its key
// passphrase, which only the explicit Forget action deletes.
import crypto from 'node:crypto'
import type { AssetDraft, Group, SavedPath } from '@shared/servers/types'
import type { AppContext, Feature } from '../../core/app-context'
import { audit } from '../../core/audit-log'
import { handle } from '../../core/ipc'
import { ServerEditor } from './server-editor'

function applyFlags(item: object, patch: object, keys: readonly string[]): void {
  const target = item as Record<string, unknown>
  const values = patch as Record<string, unknown>
  for (const key of keys) {
    if (!(key in values)) continue
    if (values[key]) target[key] = true
    else Reflect.deleteProperty(target, key)
  }
}

const MAX_IDS = 10000
function checkIds(ids: unknown): string[] {
  if (
    !Array.isArray(ids) ||
    ids.length > MAX_IDS ||
    ids.some(id => typeof id !== 'string' || !id || id.length > 200) ||
    new Set(ids).size !== ids.length
  )
    throw new Error('invalid_ids')
  return ids as string[]
}
function checkId(id: unknown): string {
  if (typeof id !== 'string' || !id || id.length > 200) throw new Error('invalid_id')
  return id
}

const byIds = (ids: string[]) => {
  const rank = new Map(ids.map((id, index) => [id, index]))
  return (a: { id: string }, b: { id: string }) => (rank.get(a.id) ?? ids.length) - (rank.get(b.id) ?? ids.length)
}
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T

export interface ServerFeatureHooks {
  setTunnelRemover(fn: (serverId: string) => void): void
  setSyncRemover(fn: (serverId: string) => void): void
}

function registerServerDelete(
  ctx: AppContext,
  removeTunnels: (serverId: string) => void,
  removeSync: (serverId: string) => void,
): void {
  const { config, extension, servers } = ctx
  handle('servers:delete', async rawId => {
    const id = checkId(rawId)
    await extension.beforeDeleteServer?.(id)
    removeTunnels(id)
    if (extension.owns(id)) return extension.removeServer(id)
    config.replaceList(
      'servers',
      config.servers.filter(s => s.id !== id),
    )
    // orphan cleanup, best-effort but reported; the key passphrase is
    // deliberately NOT touched (permanent until explicit Forget)
    const cleanup: Array<[string, () => void]> = [
      ['db-logins', () => ctx.dbLogins.removeServer(id)],
      ['sync-pairs', () => removeSync(id)],
      [
        'server-launch',
        () => {
          if (ctx.settings.forgetServer(id)) ctx.settings.save()
        },
      ],
    ]
    for (const [what, run] of cleanup) {
      try {
        run()
      } catch (error) {
        console.error(`Deleting server ${id}: ${what} cleanup failed:`, error)
        audit('server.delete_cleanup_failed', { serverId: id, what })
      }
    }
    return servers.list()
  })
}

function registerServers(
  ctx: AppContext,
  removeTunnels: (serverId: string) => void,
  removeSync: (serverId: string) => void,
): void {
  const { config, extension, servers } = ctx
  const editor = new ServerEditor(ctx)
  handle('servers:list', () => {
    Promise.resolve(extension.init()).catch(() => {})
    return servers.list()
  })
  handle('servers:save', draft => editor.save(draft))
  registerServerDelete(ctx, removeTunnels, removeSync)
  handle('servers:reorder', rawIds => {
    const ids = checkIds(rawIds)
    config.replaceList('servers', [...config.servers].sort(byIds(ids)))
    return servers.list()
  })
  handle('servers:update', async (rawId, patch) => {
    const id = checkId(rawId)
    if (!patch || typeof patch !== 'object') throw new Error('invalid_patch')
    const server = servers.find(id)
    if (extension.owns(id)) return extension.updateServer(server, patch)
    const next = config.servers.map(s => {
      if (s.id !== id) return s
      const copy = clone(s)
      applyFlags(copy, patch, ['favorite'])
      if ('group' in patch) {
        if (patch.group && config.groups.some(g => g.id === patch.group)) copy.group = patch.group
        else delete copy.group
      }
      return copy
    })
    config.replaceList('servers', next)
    return servers.list()
  })
}

export const allGroups = (ctx: AppContext): Group[] => [...ctx.config.groups, ...ctx.extension.groups()]
export const allPaths = (ctx: AppContext): SavedPath[] => [...ctx.config.savedPaths, ...ctx.extension.paths()]

function saveGroup(ctx: AppContext, draft: AssetDraft): Group[] {
  const { config, t } = ctx
  const name = draft.name?.trim()
  if (!name || name.length > 200) throw new Error(t('err.group_name_required'))
  const clash = config.groupByName(name)
  if (clash && clash.id !== draft.id) throw new Error(t('err.group_exists'))
  const existing = config.groups.find(g => g.id === draft.id)
  const next = existing
    ? config.groups.map(g => (g.id === existing.id ? { ...clone(g), name } : g))
    : [...config.groups, { id: crypto.randomUUID(), name }]
  config.replaceList('groups', next)
  return allGroups(ctx)
}

function registerGroups(ctx: AppContext): void {
  const { config, extension, servers } = ctx
  handle('groups:list', () => allGroups(ctx))
  handle('groups:save', async draft => {
    if (!draft || typeof draft !== 'object') throw new Error('invalid_group')
    if (await extension.routeAsset('groups', draft)) return allGroups(ctx)
    const groups = saveGroup(ctx, draft)
    await extension.finishAssetMove(draft)
    return groups
  })
  handle('groups:update', (rawId, patch) => {
    const id = checkId(rawId)
    if (!patch || typeof patch !== 'object') throw new Error('invalid_patch')
    if (extension.updateGroup(id, patch)) return allGroups(ctx)
    if (!config.groups.some(g => g.id === id)) return allGroups(ctx)
    const next = config.groups.map(g => {
      if (g.id !== id) return g
      const copy = clone(g)
      applyFlags(copy, patch, ['collapsed', 'favorite'])
      return copy
    })
    config.replaceList('groups', next)
    return allGroups(ctx)
  })
  handle('groups:reorder', rawIds => {
    const ids = checkIds(rawIds)
    config.replaceList('groups', [...config.groups].sort(byIds(ids)))
    return allGroups(ctx)
  })
  handle('groups:delete', async rawId => {
    const id = checkId(rawId)
    if (await extension.deleteAsset('groups', id)) return { groups: allGroups(ctx), servers: servers.list() }
    const nextGroups = config.groups.filter(g => g.id !== id)
    const nextServers = config.servers.map(s => {
      if (s.group !== id) return s
      const copy = clone(s)
      delete copy.group
      return copy
    })
    // servers first: if that persist fails nothing changed; if the groups
    // persist then fails, servers simply no longer reference the group
    config.replaceList('servers', nextServers)
    config.replaceList('groups', nextGroups)
    return { groups: allGroups(ctx), servers: servers.list() }
  })
}

function savePath(ctx: AppContext, draft: AssetDraft & { path?: string; serverId?: string }): void {
  const { config, servers, t } = ctx
  config.assertPathsReadable()
  const dir = String(draft.path || '').trim()
  if (dir.length > 4096 || (!dir.startsWith('/') && dir !== '~' && !dir.startsWith('~/')))
    throw new Error(t('err.path_required'))
  const server = draft.serverId ? servers.find(draft.serverId) : null
  const existing = config.savedPaths.find(p => p.id === draft.id)
  const entry: SavedPath = existing ? clone(existing) : { id: crypto.randomUUID(), name: '', path: dir }
  Object.assign(entry, {
    name: String(draft.name || '')
      .trim()
      .slice(0, 200),
    path: dir,
  })
  if (draft.serverId && server) {
    entry.serverId = draft.serverId
    entry.server = { host: server.host, port: server.port, user: server.user }
  } else {
    delete entry.serverId
    delete entry.server
  }
  const next = existing ? config.savedPaths.map(p => (p.id === existing.id ? entry : p)) : [...config.savedPaths, entry]
  config.replaceList('savedPaths', next)
}

function registerPaths(ctx: AppContext): void {
  const { config, extension } = ctx
  handle('paths:list', () => allPaths(ctx))
  handle('paths:save', async draft => {
    if (!draft || typeof draft !== 'object') throw new Error('invalid_path')
    if (await extension.routeAsset('paths', draft)) return allPaths(ctx)
    savePath(ctx, draft)
    await extension.finishAssetMove(draft)
    return allPaths(ctx)
  })
  handle('paths:delete', async rawId => {
    const id = checkId(rawId)
    if (await extension.deleteAsset('paths', id)) return allPaths(ctx)
    config.assertPathsReadable()
    config.replaceList(
      'savedPaths',
      config.savedPaths.filter(p => p.id !== id),
    )
    return allPaths(ctx)
  })
}

export const registerServerFeatures: Feature<ServerFeatureHooks> = ctx => {
  let removeTunnels: (serverId: string) => void = () => {}
  let removeSync: (serverId: string) => void = () => {}
  registerServers(
    ctx,
    serverId => removeTunnels(serverId),
    serverId => removeSync(serverId),
  )
  registerGroups(ctx)
  registerPaths(ctx)
  return {
    setTunnelRemover(fn) {
      removeTunnels = fn
    },
    setSyncRemover(fn) {
      removeSync = fn
    },
  }
}
