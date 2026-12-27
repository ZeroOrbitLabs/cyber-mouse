// Running commands on an SSH server: quoting, promisified callbacks, output capture, sudo.
import { shellQuote } from '@shared/shell'

/** A metadata/channel request that never answers must not hang the UI forever. Whole-file transfers
 * (fastGet/fastPut) are exempt from a total deadline; their callers cap bytes and inactivity instead. */
export const CALL_TIMEOUT_MS = 60000
const UNTIMED_METHODS = new Set(['fastGet', 'fastPut'])

/** Calls a Node-style callback method as a promise: call(sftp, 'readdir', path).
 * On timeout the underlying session is ended (a hung sftp-server would otherwise
 * queue every later request behind the dead one) and the promise rejects. */
export function call<T = unknown>(target: object, method: string, ...args: unknown[]): Promise<T> {
  return callWithTimeout<T>(target, method, UNTIMED_METHODS.has(method) ? 0 : CALL_TIMEOUT_MS, ...args)
}

export function callWithTimeout<T = unknown>(
  target: object,
  method: string,
  timeoutMs: number,
  ...args: unknown[]
): Promise<T> {
  const fn = (target as Record<string, (...a: unknown[]) => void>)[method]
  if (typeof fn !== 'function') return Promise.reject(new Error(`unsupported: ${method}`))
  return new Promise((resolve, reject) => {
    let settled = false
    const timer =
      timeoutMs > 0
        ? setTimeout(() => {
            if (settled) return
            settled = true
            try {
              ;(target as { end?: () => void }).end?.()
            } catch {
              // already closed
            }
            reject(new Error(`Timed out waiting for ${method} (${Math.round(timeoutMs / 1000)}s)`))
          }, timeoutMs)
        : undefined
    timer?.unref?.()
    try {
      fn.call(target, ...args, (error: Error | null | undefined, result: T) => {
        if (settled) return
        settled = true
        if (timer) clearTimeout(timer)
        if (error) reject(error)
        else resolve(result)
      })
    } catch (error) {
      if (!settled) {
        settled = true
        if (timer) clearTimeout(timer)
        reject(error instanceof Error ? error : new Error(String(error)))
      }
    }
  })
}

/** A single-quoted shell word. */
export const quote = shellQuote

/**
 * `cd` for an interactive shell: OpenSSH for Windows reports SFTP paths as /C:/... . The Windows shell is
 * PowerShell, where a double-quoted path would evaluate $(...) in a folder name another user planted;
 * -LiteralPath with a single-quoted string (embedded quotes doubled) takes the name literally.
 */
export const cdCommand = (dir: string): string => {
  if (!/^\/[A-Za-z]:(\/|$)/.test(dir)) return `cd ${quote(dir)}`
  const windowsPath = dir.slice(1).padEnd(3, '/')
  // PowerShell also accepts curly quotes as string delimiters; double those too
  return `Set-Location -LiteralPath '${windowsPath.replace(/['\u2018\u2019\u201a\u201b]/g, quote => quote + quote)}'`
}

/** The part of ssh2's Client the commands need. */
export interface CommandClient {
  exec(command: string, callback: (error: Error | undefined, stream: CommandStream) => void): unknown
}

export interface CommandStream {
  setEncoding(encoding: string): void
  on(event: 'data', listener: (data: string) => void): this
  on(event: 'close', listener: (code: number | null) => void): this
  on(event: 'error', listener: (error: NodeJS.ErrnoException) => void): this
  stderr: { setEncoding(encoding: string): void; on(event: 'data', listener: (data: string) => void): unknown }
  end(input?: string): void
  write(input: string): void
  close(): void
  signal?(name: string): void
}

export interface ExecOptions {
  input?: string
  timeout?: number
  max?: number
}

export interface ExecResult {
  code: number
  out: string
}

interface RawResult {
  code: number
  out: string
  err: string
  cut: boolean
  timeout: boolean
  mixed: string
}

/** The deadline covers opening the channel too: a server that never answers the exec request
 * resolves as a timeout (124) instead of hanging the caller forever. */
function runCommand(client: CommandClient, command: string, options: Required<ExecOptions>): Promise<RawResult> {
  const { input, timeout, max } = options
  return new Promise((resolve, reject) => {
    const result: RawResult = { code: 0, out: '', err: '', cut: false, timeout: false, mixed: '' }
    let stream: CommandStream | undefined
    let settled = false
    const finish = (value: RawResult): void => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolve(value)
    }
    const timer = setTimeout(() => {
      try {
        stream?.close()
      } catch {
        // already closed
      }
      finish({ ...result, code: 124, timeout: true })
    }, timeout)
    timer.unref?.()
    client.exec(command, (error, opened) => {
      if (settled) {
        try {
          opened?.close()
        } catch {
          // already closed
        }
        return
      }
      if (error) {
        settled = true
        clearTimeout(timer)
        reject(error)
        return
      }
      stream = opened
      stream.setEncoding('utf8')
      stream.stderr.setEncoding('utf8')
      stream.on('data', data => {
        if (result.out.length < max) result.out += data
        else result.cut = true
        if (result.mixed.length < max) result.mixed += data
      })
      stream.stderr.on('data', data => {
        if (result.err.length < 1e6) result.err += data
        if (result.mixed.length < max) result.mixed += data
      })
      stream.on('close', code => finish({ ...result, code: code ?? 0 }))
      // a command that exits before reading its input (sudo password) must
      // not surface as an unhandled EPIPE
      stream.on('error', (error: NodeJS.ErrnoException) => {
        if (error.code !== 'EPIPE') finish({ ...result, code: 1, err: result.err + error.message })
      })
      try {
        stream.end(input)
      } catch {
        // already closed; the close/error handler settles the result
      }
    })
  })
}

/** Runs a command; stdout and stderr are mixed, the output is capped at `max` characters. */
export async function exec(client: CommandClient, command: string, options: ExecOptions = {}): Promise<ExecResult> {
  const { input = '', timeout = 15000, max = 2e6 } = options
  const result = await runCommand(client, command, { input, timeout, max })
  return { code: result.code, out: result.mixed }
}

export interface SplitResult extends ExecResult {
  err: string
  cut: boolean
  timeout?: boolean
}

/** Runs a command with stdout and stderr apart: results on one side, errors on the other. */
export async function execSplit(
  client: CommandClient,
  command: string,
  options: ExecOptions = {},
): Promise<SplitResult> {
  const { input = '', timeout = 120000, max = 20e6 } = options
  const result = await runCommand(client, command, { input, timeout, max })
  return { code: result.code, out: result.out, err: result.err, cut: result.cut, timeout: result.timeout || undefined }
}

/** The last lines of a command's output, for an error message. */
export const lastLines = (out: string, count = 3): string => out.trim().split('\n').slice(-count).join(' ')

/** Fails with the end of the output when the command did not succeed. */
export function ensureSuccess(result: ExecResult, fallback?: string): void {
  if (result.code !== 0) throw new Error(lastLines(result.out) || fallback || `exit ${result.code}`)
}

export interface Sudo {
  /** what goes before the command: sudo reading the password on stdin, or sudo without a password */
  prefix: string
  /** the saved password followed by a newline, for stdin (never on the command line) */
  input?: string
}

export const sudoWith = (password: string | undefined): Sudo => ({
  prefix: password ? "sudo -S -p ''" : 'sudo -n',
  input: password ? password + '\n' : undefined,
})

/** The command as root: directly when already root, through sudo otherwise. */
export const asRoot = (command: string, sudo: Sudo): string =>
  `if [ "$(id -u)" = 0 ]; then ${command}; else ${sudo.prefix} ${command}; fi`
