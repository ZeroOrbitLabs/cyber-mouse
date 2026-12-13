// Device-owner authentication (macOS): Electron exposes a Touch ID prompt,
// not key wrapping. It gates actions in the app (unlock, backup export/import);
// encryption at rest stays with the keychain / backup passphrase.
import { execFile } from 'node:child_process'
import { systemPreferences } from 'electron'

export const biometricAvailable = (): boolean => process.platform === 'darwin' && systemPreferences.canPromptTouchID()

/** Prompts Touch ID when available; resolves true when unavailable so a
 * machine without Touch ID can never lock its owner out of the app itself. */
export async function biometricUnlock(reason: string): Promise<boolean> {
  if (!biometricAvailable()) return true
  try {
    await systemPreferences.promptTouchID(reason)
    return true
  } catch {
    return false
  }
}

/**
 * Device-owner authentication for sensitive actions (backup export/import):
 * Touch ID when present, otherwise the macOS account-password prompt
 * (Authorization Services via osascript administrator privileges, the
 * deviceOwnerAuthentication fallback). Never unauthenticated on macOS.
 * Other platforms keep the previous behaviour (no OS prompt available here).
 */
export async function deviceOwnerUnlock(reason: string): Promise<boolean> {
  if (process.platform !== 'darwin') return true
  if (biometricAvailable()) return biometricUnlock(reason)
  const prompt = `Cyber Mouse: ${reason.replace(/["\\]/g, '')}`
  return new Promise(resolve => {
    execFile(
      '/usr/bin/osascript',
      ['-e', `do shell script "true" with administrator privileges with prompt "${prompt}"`],
      { timeout: 120000 },
      error => resolve(!error),
    )
  })
}
