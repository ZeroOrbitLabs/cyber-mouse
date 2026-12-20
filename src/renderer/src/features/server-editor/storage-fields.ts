// The connection fields of the server types other than SSH. There are none anymore: FTP, WebDAV and SMB were
// removed in 2.5.18, so SSH / SFTP is the only server type. The helpers stay so the editor form keeps its shape.
import type { PublicServer } from '@shared/servers/types'
import { t } from '../../i18n'
import { whenMatches, type FormField, type SelectOption } from '../../ui/dialogs/form'

export const SERVER_TYPES: Array<readonly [string, string]> = [['ssh', 'type.ssh']]

export const serverTypeOptions = (): SelectOption[] => SERVER_TYPES.map(([value, key]) => [value, t(key)])

export interface StorageField extends FormField {
  /** the key of the saved server */
  map?: string
  types: readonly string[]
}

type Server = Partial<PublicServer>
type Values = Record<string, unknown>

/** s: the server edited (or the model of a duplicate); keep: the placeholder of a secret already saved. */
export function storageFields(_s: Server, _keep: string): StorageField[] {
  return []
}

/** Is this field shown, given the values of the form (its type and the controlling field)? */
export const storageFieldShown = (field: StorageField, values: Values): boolean =>
  field.types.includes(String(values.type)) && (!field.when || whenMatches(field.when, values[field.when[0]]))

/** values by field name (the SSH ones included) -> the payload of servers:save */
export function storagePayload(values: Values, fields: StorageField[]): Values {
  const out = { ...values }
  for (const field of fields) Reflect.deleteProperty(out, field.name)
  if (values.type !== 'ssh') for (const key of ['host', 'port', 'user', 'pass']) Reflect.deleteProperty(out, key)
  for (const field of fields) if (storageFieldShown(field, values)) out[field.map ?? field.name] = values[field.name]
  return out
}
