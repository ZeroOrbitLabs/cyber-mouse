// The interface is served over a privileged custom scheme, not file://.
// Since v2.5.3 the GrantFileProtocolExtraPrivileges fuse is off; with it off,
// Chromium refuses the renderer's ES module scripts from a file:// page
// (CORS, origin "null") and the window stays blank black. A standard, secure
// custom scheme keeps the fuse off and loads modules same-origin.
import fs from 'node:fs'
import path from 'node:path'
import { protocol } from 'electron'

export const APP_SCHEME = 'cyber-mouse'
export const APP_ORIGIN = `${APP_SCHEME}://app`
export const RENDERER_URL = `${APP_ORIGIN}/index.html`

const MIME: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.ttf': 'font/ttf',
  '.wasm': 'application/wasm',
  '.map': 'application/json; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
}

/** Must run before app.whenReady(). */
export function registerAppScheme(): void {
  protocol.registerSchemesAsPrivileged([
    {
      scheme: APP_SCHEME,
      privileges: { standard: true, secure: true, supportFetchAPI: true, corsEnabled: true },
    },
  ])
}

/**
 * Maps a request URL to a file inside the renderer folder, or null when the
 * URL is not ours or tries to escape the folder. Pure, for tests.
 */
export function resolveRendererPath(url: string, rendererDir: string): string | null {
  let parsed: URL
  try {
    parsed = new URL(url)
  } catch {
    return null
  }
  if (parsed.protocol !== `${APP_SCHEME}:` || parsed.hostname !== 'app') return null
  let pathname: string
  try {
    pathname = decodeURIComponent(parsed.pathname)
  } catch {
    return null
  }
  if (pathname === '/' || pathname === '') pathname = '/index.html'
  const root = path.resolve(rendererDir)
  const file = path.resolve(root, `.${pathname}`)
  if (file !== root && !file.startsWith(root + path.sep)) return null
  return file
}

/** Serves the built interface (inside app.asar when packaged) over APP_SCHEME. */
export function handleAppProtocol(rendererDir: string): void {
  protocol.handle(APP_SCHEME, async request => {
    if (request.method !== 'GET' && request.method !== 'HEAD')
      return new Response('Method not allowed', { status: 405 })
    const file = resolveRendererPath(request.url, rendererDir)
    if (!file) return new Response('Not found', { status: 404 })
    try {
      const data = await fs.promises.readFile(file)
      return new Response(request.method === 'HEAD' ? null : new Uint8Array(data), {
        status: 200,
        headers: {
          'content-type': MIME[path.extname(file).toLowerCase()] ?? 'application/octet-stream',
          'cache-control': 'no-store',
        },
      })
    } catch {
      return new Response('Not found', { status: 404 })
    }
  })
}
