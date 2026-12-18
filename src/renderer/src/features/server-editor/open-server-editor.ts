// Opens the server editor: a new server, a saved one, or a copy of one; resolves when it closes.
import { isRemovedType, REMOVED_TYPE_MESSAGE } from '@shared/servers/server-type'
import type { PublicServer } from '@shared/servers/types'
import { openDialog } from '../../ui/dialogs/dialogs'
import { toast } from '../../ui/toast'
import type { EditorInput } from './editor-state'
import ServerEditorDialog from './ServerEditorDialog.vue'

export async function openServerEditor(
  server: PublicServer | null,
  { duplicate = false, seedTeamId = '' }: { duplicate?: boolean; seedTeamId?: string } = {},
): Promise<void> {
  // a saved server of a cloud type removed in 2.5.17 is kept as it is: it cannot be edited or duplicated
  if (server && isRemovedType(server.type)) {
    toast(REMOVED_TYPE_MESSAGE, true)
    return
  }
  const input: EditorInput = { server, duplicate, seedTeamId }
  let saving = false
  const guard = { set: (busy: boolean) => (saving = busy) }
  await openDialog(ServerEditorDialog, { input, guard }, { canClose: () => !saving })
}
