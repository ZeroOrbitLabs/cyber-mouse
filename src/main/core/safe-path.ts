// Download path safety: names coming from a server are untrusted. A single
// entry name must stay a single segment, and a local target must not be a
// symlink that escapes the folder the user chose.
import fs from 'node:fs'

/** A server-supplied entry name, or throw when it could traverse. */
export function safeEntryName(name: string): string {
  if (!name || name === '.' || name === '..' || /[/\\\0]/.test(name))
    throw new Error(`Refusing unsafe file name from server: ${JSON.stringify(name)}`)
  return name
}

/** Refuse writing through a symlinked local target (file or folder). */
export async function assertNotSymlink(target: string): Promise<void> {
  const st = await fs.promises.lstat(target).catch(() => null)
  if (st?.isSymbolicLink()) throw new Error(`Refusing to write through a symbolic link: ${target}`)
}
