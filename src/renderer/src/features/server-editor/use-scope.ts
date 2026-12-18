// Where the server is kept: this computer only (account/cloud spaces were removed in 2.5.15).
import { computed } from 'vue'
import type { EditorState } from './editor-state'
import { editorText } from './editor-texts'

export type ScopeMode = 'local'

export function useScope(state: EditorState) {
  const signedIn = computed(() => false)
  const teams = computed(() => [] as Array<{ id: string; name: string }>)
  const mode = computed<ScopeMode>(() => 'local')
  const choices = computed(() => [
    { value: 'local' as const, label: editorText('localLabel'), icon: 'pin', disabled: false },
  ])
  function setTeam(teamId: string): void {
    state.teamId = teamId
    state.bastionId = ''
    state.mode = 'direct'
  }
  function setMode(_next: ScopeMode): void {
    setTeam('')
  }
  const name = computed(() => editorText('localLabel'))
  return { signedIn, teams, mode, choices, setMode, setTeam, name }
}

export type Scope = ReturnType<typeof useScope>
