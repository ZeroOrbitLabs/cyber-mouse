// Opening URLs outside the app: http/https only, never file:, smb:, or a
// custom protocol handler a server or a crafted link could abuse.
export function isWebUrl(url: string): boolean {
  try {
    return ['http:', 'https:'].includes(new URL(url).protocol)
  } catch {
    return false
  }
}

export async function safeOpenExternal(
  shell: { openExternal(url: string): Promise<void> },
  url: string,
): Promise<void> {
  if (!isWebUrl(url)) throw new Error('Refusing to open a non-web URL')
  await shell.openExternal(new URL(url).href)
}
