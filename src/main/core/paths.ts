// Where the application's files are, once bundled: the main process runs from out/main/index.js, both from the
// sources and inside the packaged app.asar, so the application root is two folders up.
import { app } from 'electron'
import path from 'node:path'
import { RENDERER_URL } from './app-protocol'

export const appRoot = path.join(__dirname, '..', '..')

/** a file the application ships next to its code (resources/) */
export const resource = (name: string): string => path.join(appRoot, 'resources', name)

/** the same file outside the archive: external programs (PowerShell) cannot read inside app.asar */
export const unpackedResource = (name: string): string =>
  resource(name).replace(/app\.asar([\\/])/, 'app.asar.unpacked$1')

export const preloadScript = (): string => path.join(appRoot, 'out', 'preload', 'index.js')

/** the interface (src/renderer), built into out/renderer */
export const rendererDir = (): string => path.join(appRoot, 'out', 'renderer')

/** the page of the window: electron-vite's dev server under `npm run dev`, otherwise the built page
 * served over the app scheme (never file:// — see app-protocol.ts) */
export const rendererUrl = (): string =>
  // dev server only: a packaged build must never load an env-chosen page
  // with the preload/IPC trust attached
  (!app.isPackaged && process.env.ELECTRON_RENDERER_URL) || RENDERER_URL

export const devIcon = (): string => path.join(appRoot, 'build', 'icon.png')
