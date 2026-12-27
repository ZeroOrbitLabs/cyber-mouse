// The transfer queue asks here when a file already exists at the target
// (there is no Transfers panel): one question at a time, answered through
// transfer:conflict-answer. Dismissing the dialog skips the file — a
// transfer must never hang waiting for an answer nobody can give.
import type { ConflictAction, ConflictQuestion } from '@shared/transfers/types'
import { t } from '../../i18n'
import { api } from '../../services/api'
import { formDialog } from '../../ui/dialogs/form'
import { toastError } from '../../ui/toast'

let chain: Promise<void> = Promise.resolve()

async function ask(question: ConflictQuestion): Promise<void> {
  const actions: ConflictAction[] = ['overwrite', 'newer', 'size', 'rename', 'skip', 'cancel']
  if (question.canResume) actions.splice(1, 0, 'resume')
  const values = await formDialog(
    t(question.directory ? 'conflict.title_dir' : 'conflict.title'),
    [
      { name: 'path', label: question.path, value: question.name, readOnly: true },
      {
        name: 'action',
        label: t('transfer.answer'),
        type: 'select',
        value: 'skip',
        options: actions.map(action => [action, t('conflict.' + action)] as const),
      },
      { name: 'all', label: t('conflict.all'), type: 'checkbox', value: false },
    ],
    t('transfer.answer'),
  ).catch(() => null)
  const action = actions.includes(values?.action as ConflictAction) ? (values?.action as ConflictAction) : 'skip'
  const answer = { action, all: values?.all === true }
  await api.invoke('transfer:conflict-answer', question.id, answer).catch(async error => {
    // one retry; if that also fails the queue defaults to skip after its timeout
    await new Promise(resolve => setTimeout(resolve, 1000))
    await api.invoke('transfer:conflict-answer', question.id, answer).catch(() => toastError(error))
  })
}

export function registerTransferConflicts(): void {
  api.on('transfer:conflict', question => {
    chain = chain.then(() => ask(question))
  })
}
