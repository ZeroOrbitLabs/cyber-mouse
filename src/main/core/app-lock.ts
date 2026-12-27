// The biometric app lock, enforced in the main process. The renderer lock
// screen is only the visible half: while locked, core/ipc.ts refuses every
// sensitive channel, so a compromised or buggy renderer cannot reach servers,
// secrets or files behind the lock screen. Fail-closed: when the setting is
// on, the app starts locked and only a successful device-owner
// authentication unlocks it. Recovery when authentication is impossible
// (helper missing): quit, set "biometricLock": false in
// userData/settings.json, relaunch — physical access to the account is the
// same trust boundary as the lock itself.
import { audit } from './audit-log'
import { deviceOwnerAuthAvailable, deviceOwnerUnlock } from './biometric'

/** Channels that must work while locked: the lock screen itself and settings read. */
export const LOCK_ALLOWED_CHANNELS = new Set([
  'security:storage-status',
  'security:unlock',
  'settings:get',
  'app:version',
])

export class AppLock {
  // fail-closed from construction: init() unlocks only when the setting is off
  locked = true

  constructor(
    private readonly enabled: () => boolean,
    private readonly reason: () => string,
    private readonly available: () => boolean = deviceOwnerAuthAvailable,
    private readonly authenticate: (reason: string) => Promise<boolean> = deviceOwnerUnlock,
  ) {}

  /** Called once settings are loaded, before the window can call IPC. */
  init(): void {
    this.locked = this.enabled()
    if (this.locked) audit('lock.engaged', { authAvailable: this.available() })
  }

  get authAvailable(): boolean {
    return this.available()
  }

  /** One unlock attempt; failure (or any error) leaves the app locked. */
  async unlock(): Promise<boolean> {
    if (!this.locked) return true
    const ok = await this.authenticate(this.reason()).catch(() => false)
    if (ok) {
      this.locked = false
      audit('lock.unlocked')
    } else {
      audit('lock.unlock_failed')
    }
    return ok
  }

  /** Throws when a channel is called while locked. */
  assertChannelAllowed(channel: string): void {
    if (this.locked && !LOCK_ALLOWED_CHANNELS.has(channel)) throw new Error('app_locked')
  }
}
