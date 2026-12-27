// Trusted SSH host-key fingerprints, kept in userData on THIS machine only —
// never in the (possibly shared/cloud) configuration folder. A fingerprint
// found in a configuration record therefore cannot suppress the first-connect
// prompt: sealing proves confidentiality, not who wrote the record, and
// anyone holding the config public key could forge a sealed server with an
// attacker's fingerprint. Pins are keyed by endpoint (host:port), so a
// connection test before saving and the saved server share one trust entry.
import fs from 'node:fs'
import path from 'node:path'
import { quarantineFile, writeFileAtomicSync } from './atomic-file'

export interface HostKeyPin {
  host: string
  port: number
  fp: string
  trustedAt: number
}

export const endpointKey = (host: string, port: number): string => `${host.trim().toLowerCase()}:${port}`

function parsePins(text: string): Map<string, HostKeyPin> {
  const parsed: unknown = JSON.parse(text)
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('bad pin file')
  const pins = new Map<string, HostKeyPin>()
  for (const [key, value] of Object.entries(parsed as Record<string, unknown>)) {
    const pin = value as Partial<HostKeyPin>
    if (typeof pin?.fp === 'string' && pin.fp && typeof pin.host === 'string' && Number.isInteger(pin.port))
      pins.set(key, { host: pin.host, port: pin.port as number, fp: pin.fp, trustedAt: pin.trustedAt ?? 0 })
  }
  return pins
}

export class HostKeyPins {
  private pins: Map<string, HostKeyPin> | null = null
  /** the pin file exists but cannot be read: every host key prompts again */
  loadError: Error | null = null

  constructor(private readonly userData: string) {}

  private get file(): string {
    return path.join(this.userData, 'hostkey-pins.json')
  }

  private load(): Map<string, HostKeyPin> {
    if (this.pins) return this.pins
    this.pins = new Map()
    try {
      this.pins = parsePins(fs.readFileSync(this.file, 'utf8'))
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
        this.loadError = error as Error
        console.error('Host-key pin file is unreadable; host keys will prompt again:', error)
      }
    }
    return this.pins
  }

  get(host: string, port: number): string | undefined {
    return this.load().get(endpointKey(host, port))?.fp
  }

  has(host: string, port: number): boolean {
    return this.load().has(endpointKey(host, port))
  }

  /** Records a user-confirmed fingerprint. Throws when it cannot be saved. */
  trust(host: string, port: number, fp: string): void {
    const pins = this.load()
    const key = endpointKey(host, port)
    const previous = pins.get(key)
    pins.set(key, { host: host.trim().toLowerCase(), port, fp, trustedAt: Date.now() })
    try {
      this.persist()
    } catch (error) {
      if (previous) pins.set(key, previous)
      else pins.delete(key)
      throw error
    }
  }

  /** Forgets the pin for an endpoint (explicit user action only). */
  forget(host: string, port: number): boolean {
    const pins = this.load()
    const key = endpointKey(host, port)
    const previous = pins.get(key)
    if (!previous) return false
    pins.delete(key)
    try {
      this.persist()
    } catch (error) {
      pins.set(key, previous)
      throw error
    }
    return true
  }

  /**
   * One-time migration of pins recorded in server records, only when the
   * configuration folder is this machine's own userData (a shared folder's
   * fingerprints are not trusted and prompt once instead).
   */
  importLegacy(servers: Array<{ host: string; port: number; fp?: string }>): number {
    // strictly once: a pin the user later forgets must never resurrect
    // from the stale fp still sitting in the server record
    const marker = path.join(this.userData, 'hostkey-pins-legacy-imported')
    if (fs.existsSync(marker)) return 0
    const pins = this.load()
    let added = 0
    for (const server of servers) {
      if (!server.fp || !server.host) continue
      const key = endpointKey(server.host, server.port)
      if (!pins.has(key)) {
        pins.set(key, {
          host: server.host.trim().toLowerCase(),
          port: server.port,
          fp: server.fp,
          trustedAt: Date.now(),
        })
        added++
      }
    }
    if (added) this.persist()
    writeFileAtomicSync(marker, new Date().toISOString())
    return added
  }

  private persist(): void {
    if (this.loadError && fs.existsSync(this.file)) {
      const quarantined = quarantineFile(this.file)
      console.error(`Unreadable host-key pin file preserved at ${quarantined}`)
      this.loadError = null
    }
    writeFileAtomicSync(this.file, JSON.stringify(Object.fromEntries(this.load()), null, 2))
  }
}
