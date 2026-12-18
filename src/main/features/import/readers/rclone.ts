// rclone.conf: one section per remote; an encrypted file needs its master password, passwords are "obscured".
// The cloud remotes (s3, azureblob, azurefiles, dropbox, onedrive, drive) are skipped: removed in 2.5.17.
import { rcloneDecryptConfig, rcloneIsEncrypted, rcloneReveal } from '../client-secrets'
import { checkSize, ini, type Entry } from './common'

type Values = Record<string, string>
type Remote = (name: string, values: Values) => Entry | null

const truthy = (value: string | undefined): boolean => /^(true|1|yes)$/i.test(value || '')

/** an error the import shows as "master password required" or "wrong master password" */
function masterError(code: 'master_required' | 'master_wrong'): Error {
  return Object.assign(new Error(code), { code })
}

function clearText(text: string, master: string | undefined): string {
  if (!rcloneIsEncrypted(text)) return text
  const clear = rcloneDecryptConfig(text, master)
  if (!clear) throw masterError(master ? 'master_wrong' : 'master_required')
  return clear
}

/** the obscured password of SFTP, FTP and WebDAV remotes */
function withPassword(name: string, values: Values, entry: Omit<Entry, 'name' | 'pw'>): Entry {
  const pass = values.pass ? rcloneReveal(values.pass) : null
  let pw: Entry['pw'] = values.pass ? 'ok' : 'none'
  if (values.pass && pass === null) pw = 'locked'
  return { ...entry, name, ...(pass ? { pass } : {}), pw }
}

const sftp: Remote = (name, values) =>
  values.host
    ? withPassword(name, values, {
        type: 'ssh',
        host: values.host,
        port: Number(values.port) || 22,
        user: values.user || '',
        key: values.key_file || undefined,
      })
    : null

const ftp: Remote = (name, values) => {
  if (!values.host) return null
  let security = truthy(values.explicit_tls) ? 'explicit' : 'none'
  if (truthy(values.tls)) security = 'implicit'
  const port = Number(values.port) || (security === 'implicit' ? 990 : 21)
  return withPassword(name, values, { type: 'ftp', host: values.host, port, user: values.user || '', security })
}

const webdav: Remote = (name, values) => {
  try {
    const host = new URL(values.url as string).host
    return withPassword(name, values, { type: 'webdav', host, url: values.url, user: values.user || '' })
  } catch {
    return null
  }
}

const REMOTES: Record<string, Remote> = { sftp, ftp, webdav }

export function rclone(text: string, { master }: { master?: string } = {}): Entry[] {
  checkSize(text)
  return ini(clearText(text, master)).flatMap(({ name, values }) => {
    const read = Object.hasOwn(REMOTES, values.type ?? '') ? REMOTES[values.type as string] : undefined
    const entry = read ? read(name, values) : null
    return entry ? [entry] : []
  })
}
