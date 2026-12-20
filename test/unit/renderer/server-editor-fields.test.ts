// The server editor: SSH is the only type (FTP/WebDAV/SMB removed in 2.5.18),
// and the summary beside the form.
import { describe, expect, it } from 'vitest'
import { computed, ref } from 'vue'
import { initialState, type EditorInput } from '../../../src/renderer/src/features/server-editor/editor-state'
import {
  SERVER_TYPES,
  storageFieldShown,
  storageFields,
  storagePayload,
} from '../../../src/renderer/src/features/server-editor/storage-fields'
import { useSummary } from '../../../src/renderer/src/features/server-editor/use-summary'

const fields = storageFields({}, '(saved)')
const shown = (type: string, extra: Record<string, unknown> = {}) =>
  fields.filter(field => storageFieldShown(field, { type, ...extra })).map(field => field.map ?? field.name)

describe('storage fields', () => {
  it('SSH is the only server type and has no storage fields', () => {
    expect(SERVER_TYPES).toEqual([['ssh', 'type.ssh']])
    expect(fields).toEqual([])
    expect(shown('ssh')).toEqual([])
  })

  it('keeps the SSH address of an SSH server', () => {
    const payload = storagePayload({ type: 'ssh', host: 'web.example.com', port: '22', user: 'root' }, fields)
    expect(payload).toEqual({ type: 'ssh', host: 'web.example.com', port: '22', user: 'root' })
  })
})

describe('summary', () => {
  const input: EditorInput = { server: null, duplicate: false, seedTeamId: '' }
  const parts = (bastion: { name: string } | null = null) =>
    ({
      keys: { chosen: ref(null) },
      network: { bastion: computed(() => bastion) },
      scope: { signedIn: ref(false), name: ref('') },
    }) as never
  const rows = (state: ReturnType<typeof initialState>, p = parts()) =>
    Object.fromEntries(useSummary(state, fields, p).value.map(row => [row.key, row.value]))

  it('shows an SSH server with its port, login and network', () => {
    const state = initialState(input, fields, {}, name => name)
    Object.assign(state, { name: ' Web ', host: 'web.example.com', port: '2222', user: '' })
    const summary = rows(state)
    expect(summary.name).toBe('Web')
    expect(summary.host).toBe('web.example.com : 2222')
    expect(summary.user).toBe('—')
    expect(summary).toHaveProperty('auth')
    expect(summary).not.toHaveProperty('location')
  })

  it('names the bastion an SSH server goes through', () => {
    const state = initialState(input, fields, {}, name => name)
    state.mode = 'bastion'
    expect(rows(state, parts({ name: 'Jump' })).network).toContain('Jump')
  })
})
