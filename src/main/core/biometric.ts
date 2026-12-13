// Touch ID (macOS): Electron exposes an authentication prompt, not key
// wrapping. It gates actions in the app (unlock, backup export/import);
// encryption at rest stays with the keychain / backup passphrase.
import { systemPreferences } from 'electron'

export const biometricAvailable = (): boolean => process.platform === 'darwin' && systemPreferences.canPromptTouchID()

/** Prompts Touch ID when available; resolves true when unavailable so a
 * machine without Touch ID can never lock its owner out. */
export async function biometricUnlock(reason: string): Promise<boolean> {
  if (!biometricAvailable()) return true
  try {
    await systemPreferences.promptTouchID(reason)
    return true
  } catch {
    return false
  }
}
