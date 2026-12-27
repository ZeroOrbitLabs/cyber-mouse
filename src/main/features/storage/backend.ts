// The interface the local disk implements, made to look like an SFTP
// session by sftp-over.ts. Paths are POSIX-style and absolute ('/a/b').
import type { Readable } from 'node:stream'

export interface Entry {
  name: string
  dir: boolean
  size?: number
  /** ms */
  mtime?: number
  mode?: number
  /** a symbolic link (lstat/list): never followed by tree walks */
  link?: boolean
  user?: string
  group?: string
}

export type Stat = Omit<Entry, 'name'> & { name?: string }

export interface Backend {
  /** checks the connection and the credentials */
  ping(): Promise<void>
  stat(p: string): Promise<Stat>
  /** like stat, but a symbolic link is reported as a link, not its target */
  lstat?(p: string): Promise<Stat>
  list(p: string): Promise<Entry[]>
  mkdir(p: string, mode?: number): Promise<unknown>
  remove(p: string, dir?: boolean): Promise<unknown>
  move(a: string, b: string): Promise<unknown>
  put(p: string, body: Buffer | string): Promise<unknown>
  putFile(p: string, file: string): Promise<unknown>
  /** start: byte offset (resume) */
  get(p: string, start?: number): Promise<Readable>
  /** uploads as the data arrives (no staging file); offset > 0 continues a partial file */
  putStream?(p: string, stream: Readable, offset?: number, mode?: number): Promise<unknown>
  /** an interrupted upload can continue in the middle of the file */
  resumableWrite?: boolean
  chmod?(p: string, mode: number): Promise<unknown>
  close?(): unknown
}

export type StorageError = Error & { code?: string | number; status?: number; ownerChanged?: boolean }

export function storageError(message: string, code: string, status?: number): StorageError {
  return Object.assign(new Error(message), { code, ...(status ? { status } : {}) })
}

export const notFound = (p: string): StorageError => storageError('No such file: ' + p, 'ENOENT', 404)
