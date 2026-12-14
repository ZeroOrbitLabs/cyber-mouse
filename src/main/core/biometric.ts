// Device-owner authentication (macOS). It gates actions in the app (unlock,
// backup export/import); encryption at rest stays with the keychain / backup
// passphrase.
//
// The app-unlock path deliberately does NOT use Electron's promptTouchID:
// on macOS that promise can stay unsettled even after the owner confirms
// (known Electron issue), and chaining it into a second password prompt
// left the lock screen on "Unlocking…" indefinitely. Instead unlock uses a
// single system authentication dialog (`osascript … with administrator
// privileges`), which offers Touch ID when enabled and the account password
// otherwise, with a hard timeout that kills the prompt process.
import { execFile } from 'node:child_process'
import { systemPreferences } from 'electron'

export const biometricAvailable = (): boolean => process.platform === 'darwin' && systemPreferences.canPromptTouchID()

/** Hard bound for the system authentication dialog. */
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

/** Single system authentication dialog: Touch ID when enabled for admin
 * authentication, account password otherwise. Bounded: on timeout the
 * osascript process is killed (SIGKILL, so a stuck dialog cannot outlive
 * the bound) and the attempt resolves false. */
function systemAuthPrompt(reason: string): Promise<boolean> {
  const prompt = `Cyber Mouse: ${reason.replace(/["\\]/g, '')}`
  return singleFlight(
    () =>
      new Promise<boolean>(resolve => {
        execFile(
          '/usr/bin/osascript',
          ['-e', `do shell script "true" with administrator privileges with prompt "${prompt}"`],
          { timeout: AUTH_PROMPT_TIMEOUT_MS, killSignal: 'SIGKILL' },
          error => resolve(!error),
        )
      }),
    // Slightly above the execFile timeout so the kill lands first and the
    // callback, not the race, decides the result in the normal timeout path.
    AUTH_PROMPT_TIMEOUT_MS + 5_000,
  )
}

/**
 * Device-owner authentication for app unlock and backup export/import:
 * one bounded system dialog on macOS. Other platforms keep the previous
 * behaviour (no OS prompt available here).
 */
export async function deviceOwnerUnlock(reason: string): Promise<boolean> {
  if (process.platform !== 'darwin') return true
  return systemAuthPrompt(reason)
}
