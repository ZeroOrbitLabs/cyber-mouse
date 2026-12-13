// Device-owner authentication (macOS): Electron exposes a Touch ID prompt,
// not key wrapping. It gates actions in the app (unlock, backup export/import);
// encryption at rest stays with the keychain / backup passphrase.
import { execFile } from 'node:child_process'
import { systemPreferences } from 'electron'

export const biometricAvailable = (): boolean => process.platform === 'darwin' && systemPreferences.canPromptTouchID()

const PROMPT_TIMEOUT_MS = 90_000
let pendingPrompt: Promise<boolean> | null = null

function withTimeout(promise: Promise<boolean>): Promise<boolean> {
  return Promise.race([promise, new Promise<boolean>(resolve => setTimeout(() => resolve(false), PROMPT_TIMEOUT_MS))])
}

/** One native prompt at a time: concurrent Touch ID requests can leave the
 * first promise unsettled on macOS, which froze the app on its lock page. */
function singleFlight(run: () => Promise<boolean>): Promise<boolean> {
  pendingPrompt ??= withTimeout(run()).finally(() => {
    pendingPrompt = null
  })
  return pendingPrompt
}

/** Prompts Touch ID when available; resolves true when unavailable so a
 * machine without Touch ID can never lock its owner out of the app itself. */
export async function biometricUnlock(reason: string): Promise<boolean> {
  if (!biometricAvailable()) return true
  return singleFlight(async () => {
    try {
      await systemPreferences.promptTouchID(reason)
      return true
    } catch {
      return false
    }
  })
}

function passwordUnlock(reason: string): Promise<boolean> {
  const prompt = `Cyber Mouse: ${reason.replace(/["\\]/g, '')}`
  return singleFlight(
    () =>
      new Promise(resolve => {
        execFile(
          '/usr/bin/osascript',
          ['-e', `do shell script "true" with administrator privileges with prompt "${prompt}"`],
          { timeout: PROMPT_TIMEOUT_MS },
          error => resolve(!error),
        )
      }),
  )
}

/**
 * Device-owner authentication: Touch ID first, then the macOS account
 * password. promptTouchID can reject after the password fallback is used
 * (or never settle), so a failed/timed-out Touch ID prompt must still give
 * the owner a password path instead of a blank locked page.
 * Other platforms keep the previous behaviour (no OS prompt available here).
 */
export async function deviceOwnerUnlock(reason: string): Promise<boolean> {
  if (process.platform !== 'darwin') return true
  if (biometricAvailable() && (await biometricUnlock(reason))) return true
  return passwordUnlock(reason)
}
