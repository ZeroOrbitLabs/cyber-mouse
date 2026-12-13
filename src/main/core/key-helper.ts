// The Rust key helper (native/key-helper): a separate process that holds a
// decrypted SSH private key and serves the ssh-agent protocol on a Unix
// socket. Electron hands it the key *path* and the passphrase once over a
// stdin pipe (never argv/env); after that, signing happens in the helper
// and the private key material never enters the Electron processes.
// ssh2 talks to the socket exactly like a system ssh-agent.
import { spawn, type ChildProcess } from 'node:child_process'
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'

export type KeyHelperResult =
  { socket: string } | { error: 'need-passphrase' | 'bad-passphrase' | 'unsupported' | 'io' }

interface Running {
  proc: ChildProcess
  socket: string
  ready: Promise<KeyHelperResult>
}

export class KeyHelperManager {
  private readonly running = new Map<string, Running>()

  constructor(
    private readonly binaryPath: string,
    private readonly socketDir: string,
    /** Touch ID gate: asked for every signature when approval is required */
    private readonly approveSign: () => Promise<boolean>,
  ) {}

  get available(): boolean {
    return fs.existsSync(this.binaryPath)
  }

  /**
   * A live agent socket for this key file, starting the helper if needed.
   * A running helper is reused (it already holds the decrypted key), so
   * the passphrase crosses the pipe at most once per key per app session.
   */
  async socketFor(keyPath: string, passphrase: string | undefined, requireApproval: boolean): Promise<KeyHelperResult> {
    const cacheKey = `${keyPath}\0${requireApproval ? 'gate' : 'open'}`
    const existing = this.running.get(cacheKey)
    if (existing && existing.proc.exitCode === null) return existing.ready
    this.running.delete(cacheKey)
    if (!this.available) return { error: 'io' }
    if (!this.ensureSocketDir()) return { error: 'io' }
    const socket = path.join(
      this.socketDir,
      `key-${crypto.createHash('sha256').update(cacheKey).digest('hex').slice(0, 16)}.sock`,
    )
    const args = ['--key', keyPath, '--socket', socket, ...(requireApproval ? ['--require-approval'] : [])]
    const proc = spawn(this.binaryPath, args, { stdio: ['pipe', 'pipe', 'ignore'] })
    const ready = new Promise<KeyHelperResult>(resolve => {
      let buffer = ''
      let settled = false
      const settle = (result: KeyHelperResult) => {
        if (!settled) {
          settled = true
          resolve(result)
        }
      }
      const timer = setTimeout(() => settle({ error: 'io' }), 15000)
      proc.stdout?.setEncoding('utf8')
      proc.stdout?.on('data', (chunk: string) => {
        buffer += chunk
        let newline: number
        while ((newline = buffer.indexOf('\n')) >= 0) {
          const line = buffer.slice(0, newline).trim()
          buffer = buffer.slice(newline + 1)
          if (line === 'READY') {
            clearTimeout(timer)
            settle({ socket })
          } else if (line.startsWith('ERROR ')) {
            clearTimeout(timer)
            settle({ error: line.slice(6) as 'need-passphrase' | 'bad-passphrase' | 'unsupported' | 'io' })
          } else if (line.startsWith('SIGN_REQUEST ')) {
            const id = line.slice('SIGN_REQUEST '.length)
            void this.approveSign()
              .catch(() => false)
              .then(ok => proc.stdin?.write(`${ok ? 'APPROVE' : 'DENY'} ${id}\n`))
          }
        }
      })
      proc.on('error', () => settle({ error: 'io' }))
      proc.on('exit', () => {
        // let a final ERROR line on stdout win over the exit event
        setTimeout(() => settle({ error: 'io' }), 100)
        if (this.running.get(cacheKey)?.proc === proc) this.running.delete(cacheKey)
      })
    })
    // the passphrase crosses once, base64 on the stdin pipe; the helper
    // zeroizes its copy right after decrypting the key
    proc.stdin?.write(Buffer.from(passphrase ?? '', 'utf8').toString('base64') + '\n')
    this.running.set(cacheKey, { proc, socket, ready })
    const result = await ready
    if ('error' in result && this.running.get(cacheKey)?.proc === proc) this.running.delete(cacheKey)
    return result
  }

  /** Socket folder: 0700 and owned by us, even if it already existed. */
  private ensureSocketDir(): boolean {
    fs.mkdirSync(this.socketDir, { recursive: true, mode: 0o700 })
    fs.chmodSync(this.socketDir, 0o700)
    return typeof process.getuid !== 'function' || fs.statSync(this.socketDir).uid === process.getuid()
  }

  /** Helpers also exit on their own when the stdin pipe closes at quit. */
  dispose(): void {
    for (const { proc } of this.running.values()) proc.kill()
    this.running.clear()
  }
}

/** Where the helper binary lives: app Resources when packaged, the cargo
 * target dir in development. */
export function keyHelperBinaryPath(resourcesPath: string, appPath: string): string {
  const packaged = path.join(resourcesPath, 'key-helper')
  if (fs.existsSync(packaged)) return packaged
  return path.join(appPath, 'native', 'key-helper', 'target', 'release', 'cyber-mouse-key-helper')
}
