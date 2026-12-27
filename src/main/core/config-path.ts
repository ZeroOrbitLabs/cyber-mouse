// The configuration folder: the application data folder by default, or one the user chose (a synced folder), into
// which the current configuration may be copied. Copies never follow symlinks
// and land with private modes (0600 files, 0700 folders).
import fs from 'node:fs'
import path from 'node:path'
import { writeFileAtomicSync } from './atomic-file'

const CONFIG_DIRS = ['servers', 'actions']
const CONFIG_FILES = ['groups.json', 'paths.json', 'paths.json.bak', 'log-favorites.json', 'db-logins.json']

const holdsJson = (dir: string): boolean =>
  fs.existsSync(dir) && fs.readdirSync(dir).some(file => file.endsWith('.json'))

/** the folder already holds a Cyberdog configuration */
export function hasCyberdogConfig(dir: string | null | undefined): boolean {
  if (!dir || !fs.existsSync(dir)) return false
  if (CONFIG_FILES.some(name => fs.existsSync(path.join(dir, name)))) return true
  return CONFIG_DIRS.some(name => holdsJson(path.join(dir, name)))
}

function copyEntry(source: string, target: string): void {
  const stat = fs.lstatSync(source)
  if (stat.isSymbolicLink()) {
    console.warn(`Skipping symlinked configuration entry: ${source}`)
    return
  }
  if (stat.isDirectory()) {
    fs.mkdirSync(target, { recursive: true, mode: 0o700 })
    try {
      fs.chmodSync(target, 0o700)
    } catch {
      /* best-effort */
    }
    for (const name of fs.readdirSync(source)) copyEntry(path.join(source, name), path.join(target, name))
    return
  }
  if (stat.isFile()) writeFileAtomicSync(target, fs.readFileSync(source))
}

/** copies the configuration files and folders; the other files of the target stay */
export function copyCyberdogConfig(sourceDir: string, targetDir: string): void {
  fs.mkdirSync(targetDir, { recursive: true, mode: 0o700 })
  for (const name of [...CONFIG_DIRS, ...CONFIG_FILES]) {
    const source = path.join(sourceDir, name)
    if (!fs.existsSync(source)) continue
    copyEntry(source, path.join(targetDir, name))
  }
}

interface PathsApp {
  getPath(name: 'appData'): string
  setPath(name: 'userData', dir: string): void
}

/** userData is <appData>/Cyberdog in every edition and channel; Electron wants the folder to exist */
export function initializeUserData(app: PathsApp): string {
  const dir = path.join(app.getPath('appData'), 'Cyberdog')
  fs.mkdirSync(dir, { recursive: true })
  app.setPath('userData', dir)
  return dir
}
