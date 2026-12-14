// Device-owner authentication (macOS). It gates actions in the app (unlock,
// backup export/import); encryption at rest stays with the keychain / backup
// passphrase.
//
// App unlock uses the bundled native auth helper (native/auth-helper), which
// asks LocalAuthentication for .deviceOwnerAuthentication: Touch ID when
// available, macOS account password as the system fallback. Two earlier
// paths failed on real Macs and must not come back:
//   - Electron's promptTouchID: its promise can stay unsettled even after
//     the owner confirms, freezing the lock screen (v2.5.5).
//   - `osascript … with administrator privileges`: a password-only
//     "script wants to modify your data" dialog with no Touch ID (v2.5.6).
// The helper reports its result as an exit code and the main process
// enforces a hard timeout that kills it, so a stuck prompt always resolves
// to a visible failure with retry, never an infinite "Unlocking…".
import { execFile } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import { app, systemPreferences } from 'electron'

export const biometricAvailable = (): boolean => process.platform === 'darwin' && systemPreferences.canPromptTouchID()

/** Hard bound for the device-owner authentication prompt. */
export const AUTH_PROMPT_TIMEOUT_MS = 60_000
/** Bound for the per-signature Touch ID gate in the key helper. */
const TOUCH_ID_TIMEOUT_MS = 30_000

let pendingPrompt: Promise<boolean> | null = null

/** Resolve false if `promise` has not settled within `ms`; always clears the
 * timer so a late settlement cannot leak or flip an already-decided result. */
export function withTimeout(promise: Promise<boolean>, ms: number): Promise<boolean> {
  return new Promise<boolean>(resolve => {
    const timer = setTimeout(() => resolve(false), ms)
    promise.then(
      ok => {
        clearTimeout(timer)
        resolve(ok)
      },
      () => {
        clearTimeout(timer)
        resolve(false)
      },
    )
  })
}

/** One native prompt at a time: concurrent requests share the pending one.
 * The generation check stops a stale prompt's cleanup from clearing a newer
 * prompt that started after the stale one timed out. */
export function singleFlight(run: () => Promise<boolean>, timeoutMs: number): Promise<boolean> {
  if (pendingPrompt) return pendingPrompt
  const prompt = withTimeout(
    (async () => {
      try {
        return await run()
      } catch {
        return false
      }
    })(),
    timeoutMs,
  )
  pendingPrompt = prompt
  void prompt.finally(() => {
    if (pendingPrompt === prompt) pendingPrompt = null
  })
  return prompt
}

/** Touch ID gate for key-helper signatures. Resolves true when unavailable
 * so a machine without Touch ID can never lock its owner out; a hung
 * promptTouchID resolves false at the timeout (signature denied, retryable)
 * instead of hanging the signature forever. */
export async function biometricUnlock(reason: string): Promise<boolean> {
  if (!biometricAvailable()) return true
  return singleFlight(async () => {
    await systemPreferences.promptTouchID(reason)
    return true
  }, TOUCH_ID_TIMEOUT_MS)
}

/** Where the auth helper binary lives: app Resources when packaged, the
 * native/auth-helper folder in development. */
export function authHelperBinaryPath(resourcesPath: string, appPath: string): string {
  const packaged = path.join(resourcesPath, 'auth-helper')
  if (fs.existsSync(packaged)) return packaged
  return path.join(appPath, 'native', 'auth-helper', 'auth-helper')
}

function resolveAuthHelper(): string {
  return authHelperBinaryPath(process.resourcesPath ?? '', app.getAppPath())
}

/** True when the lock screen can actually authenticate on this Mac: the
 * bundled helper is present (it offers Touch ID or the account password).
 * Unlike biometricAvailable this does not require Touch ID hardware. */
export function deviceOwnerAuthAvailable(): boolean {
  return process.platform === 'darwin' && fs.existsSync(resolveAuthHelper())
}

/** Map the helper's exit code to an unlock decision. 0 = authenticated,
 * 2 = device-owner authentication unavailable on this Mac (no Touch ID and
 * no account password): resolve true so the owner is never locked out of
 * their own app by a machine that cannot authenticate anyone. Everything
 * else (cancelled, failed, killed, spawn error) is a denial. */
export function authHelperExitDecision(code: number | null): boolean {
  return code === 0 || code === 2
}

/** Run the native helper once. Bounded: on timeout the helper is killed
 * (SIGKILL, so a stuck prompt cannot outlive the bound) and the attempt
 * resolves false. A missing helper is a denial, not a silent pass: the
 * packaged build must ship it (afterPack fails the build otherwise). */
export function runAuthHelper(helperPath: string, reason: string, timeoutMs: number): Promise<boolean> {
  return new Promise<boolean>(resolve => {
    execFile(helperPath, ['--reason', reason], { timeout: timeoutMs, killSignal: 'SIGKILL' }, error => {
      if (!error) return resolve(true)
      const code = typeof error.code === 'number' ? error.code : null
      resolve(authHelperExitDecision(code))
    })
  })
}

/**
 * Device-owner authentication for app unlock and backup export/import:
 * native LocalAuthentication via the bundled helper on macOS. Other
 * platforms keep the previous behaviour (no OS prompt available here).
 */
export async function deviceOwnerUnlock(reason: string): Promise<boolean> {
  if (process.platform !== 'darwin') return true
  return singleFlight(
    () => runAuthHelper(resolveAuthHelper(), reason, AUTH_PROMPT_TIMEOUT_MS),
    // Slightly above the execFile timeout so the kill lands first and the
    // callback, not the race, decides the result in the normal timeout path.
    AUTH_PROMPT_TIMEOUT_MS + 5_000,
  )
}
