// Opens SSH connections to saved servers: credentials (saved, from a vault, or the SSH agent), passphrases kept in
// memory, and the host key trusted on first use.
import fs from 'node:fs'
import { Client, utils as sshUtils } from 'ssh2'
import { fixSwappedAddress } from '@shared/servers/address'
import type { StoredServer } from '@shared/servers/types'
import type { SshClient } from './connections'
import type { ConnectionAuth, ConnectOptions, WorkspaceExtension } from './extension'
import type { Translate } from './i18n'
import type { KeyHelperManager } from './key-helper'
import { decryptSecret } from './secrets'

export const KEY_PASSPHRASE_REQUIRED = 'KEY_PASSPHRASE_REQUIRED'
/** ssh2's error for a key it reads but does not know (it is not a wrong passphrase) */
export const UNSUPPORTED_KEY_TYPE = /Unsupported (?:OpenSSH )?(?:private |public )?key type/i

const READY_TIMEOUT = 30000

/** The agent socket path when it exists and is a socket, else undefined. */
export function usableAgentSocket(sock: string | undefined): string | undefined {
  if (!sock) return undefined
  try {
    const st = fs.lstatSync(sock)
    if (!st.isSocket()) return undefined
    // another local user's planted socket must not receive agent requests
    if (typeof process.getuid === 'function' && st.uid !== process.getuid()) return undefined
    const parent = fs.statSync(sock.slice(0, sock.lastIndexOf('/')) || '/')
    if (parent.mode & 0o022) return undefined
    return sock
  } catch {
    return undefined
  }
}
const KEEPALIVE = 15000

/** Strict post-quantum mode offers exactly one key exchange; nothing classical to fall back to. */
export const strictPostQuantumAlgorithms = () => ({ kex: ['mlkem768x25519-sha256'] })

/** Standard connection timing: no slow-network cipher/compress/kex limits and
 * no forced TCP_NODELAY. A first-connect fingerprint prompt gets a longer
 * readyTimeout so it does not race the handshake timeout. */
export function weakNetworkConnectOptions(knownFingerprint: string | undefined): {
  keepaliveInterval: number
  keepaliveCountMax: number
  readyTimeout: number
} {
  // Weak-network tolerance: a keepalive every 15s, but only give up after
  // 6 unanswered (90s of silence) instead of 3, so a tunnel stall, roaming
  // handover or congested link does not drop a live session. Detection of a
  // truly dead peer is slower; nothing else changes — no protocol, cipher or
  // auth setting is forced, so this cannot lock a user out.
  return {
    keepaliveInterval: KEEPALIVE,
    keepaliveCountMax: 6,
    readyTimeout: knownFingerprint ? READY_TIMEOUT : 120000,
  }
}

interface ConnectorDeps {
  extension: () => WorkspaceExtension
  t: Translate
  /** saves the host key fingerprint learnt on the first connection */
  persistServers: () => void
  isMas: boolean
  isWin: boolean
  /** the user chose to forward the SSH agent to this server (Behaviour page of the server) */
  agentForward: (serverId: string | undefined) => boolean
  /** ask the user to confirm a host key fingerprint never seen for this server */
  confirmHostKey: (server: StoredServer, fingerprint: string) => Promise<boolean>
  /** Rust key helper: file keys are held and signed there, not in Electron */
  keyHelper?: KeyHelperManager
  /** gate every helper signature behind Touch ID (biometric lock setting) */
  gateSignatures?: () => boolean
  /** strict post-quantum key exchange: mlkem768x25519-sha256 only, no classical fallback */
  strictPostQuantumKex?: () => boolean
}

/** What a presented host key means for a server: known, changed, or first sight. */
export function hostKeyDecision(known: string | undefined, fingerprint: string): 'known' | 'changed' | 'new' {
  if (!known) return 'new'
  return known === fingerprint ? 'known' : 'changed'
}

/** A SHA-256 fingerprint (hex from ssh2) in OpenSSH form, to compare with ssh-keygen -lf. */
export const formatFingerprint = (fingerprint: string): string =>
  'SHA256:' + Buffer.from(fingerprint, 'hex').toString('base64').replace(/=+$/, '')

/** A client that is still authenticating with credentials from a vault: closed when the vault locks. */
export interface PendingClient {
  client: Client
  server: StoredServer
}

export class SshConnector {
  /** passphrases typed by the user, by key file (or 'cloud:<server id>' for keys from a team) */
  readonly passphrases = new Map<string, string>()
  /** set by keys registration: reload remembered passphrases from the permanent store */
  reloadPassphrases: (() => void) | undefined
  readonly pending = new Set<PendingClient>()
  /** one host-key prompt per server, however many connections race to be first */
  private readonly hostKeyPrompts = new Map<string, Promise<boolean>>()

  constructor(private readonly deps: ConnectorDeps) {}

  /** The SSH agent of this computer (none in the sandboxed edition).
   * A stale SSH_AUTH_SOCK (common when launched from Finder) must not kill the
   * connection: ssh2 fails the whole connect with "Failed to connect to
   * agent", so a missing/invalid socket means no agent and no forwarding,
   * and private-key/password auth continues. */
  agent(auth: ConnectionAuth | null | undefined): string | undefined {
    if (auth || this.deps.isMas) return undefined
    if (this.deps.isWin) return process.env.SSH_AUTH_SOCK || '\\\\.\\pipe\\openssh-ssh-agent'
    return usableAgentSocket(process.env.SSH_AUTH_SOCK)
  }

  password(server: StoredServer, auth: ConnectionAuth | null | undefined): string | undefined {
    if (server.authMode === 'key') return undefined
    return auth?.password || decryptSecret(server.pass)
  }

  privateKey(server: StoredServer, auth: ConnectionAuth | null | undefined): string | Buffer | undefined {
    if (server.authMode === 'password') return undefined
    return auth?.privateKey || (server.key && fs.existsSync(server.key) ? fs.readFileSync(server.key) : undefined)
  }

  private readKeyFile(key: string | undefined): Buffer | undefined {
    if (!key) return undefined
    try {
      return fs.readFileSync(key)
    } catch {
      return undefined
    }
  }

  /** Credentials for the workspace extension (bastion hops). */
  async credentials(server: StoredServer) {
    const auth = await this.deps.extension().connectionAuth(server)
    return {
      password: server.authMode === 'key' ? undefined : (auth?.password ?? decryptSecret(server.pass)),
      privateKey: server.authMode === 'password' ? undefined : auth?.privateKey || this.readKeyFile(server.key),
      passphrase: auth?.passphrase || (server.key ? this.passphrases.get(server.key) : undefined),
      agent: this.agent(auth),
      agentForward: this.forwardsAgent(server, auth),
    }
  }

  /** ssh -A: only with the agent of this computer, and only when asked for this server */
  forwardsAgent(server: StoredServer, auth: ConnectionAuth | null | undefined): boolean {
    return !!this.agent(auth) && this.deps.agentForward(server.id)
  }

  async connect(server: StoredServer, options: ConnectOptions = {}): Promise<SshClient> {
    const extension = this.deps.extension()
    if (server.networkAccess && server.networkAccess.mode !== 'direct') return extension.openConnection(server, options)
    const auth = await extension.connectionAuth(server)
    let pending: PendingClient | undefined
    try {
      return await new Promise<SshClient>((resolve, reject) => {
        const client = new Client()
        if (auth) {
          pending = { client, server }
          this.pending.add(pending)
          client.once('close', () => reject(new Error(auth.error || 'connection_closed')))
        }
        void this.start(client, server, auth, { resolve, reject }).catch(error =>
          reject(error instanceof Error ? error : new Error(String(error))),
        )
      })
    } finally {
      if (pending) this.pending.delete(pending)
      if (auth) Object.assign(auth, { password: '', privateKey: '', passphrase: '' })
    }
  }

  private kexAlgorithms(): { algorithms?: ReturnType<typeof strictPostQuantumAlgorithms> } {
    return this.deps.strictPostQuantumKex?.() ? { algorithms: strictPostQuantumAlgorithms() } : {}
  }

  private async start(
    client: Client,
    server: StoredServer,
    auth: ConnectionAuth | null | undefined,
    done: { resolve: (client: SshClient) => void; reject: (error: Error) => void },
  ): Promise<void> {
    let privateKey = this.privateKey(server, auth)
    let passphrase = auth?.passphrase || (server.key ? this.passphrases.get(server.key) : undefined)
    if (!passphrase && server.key && !auth) {
      try {
        this.reloadPassphrases?.()
      } catch {
        /* store unreadable right now; prompt path below still applies */
      }
      passphrase = this.passphrases.get(server.key)
    }
    let agent = this.agent(auth)
    let agentForward = this.forwardsAgent(server, auth)
    const helper = await this.helperSocket(server, auth, passphrase, agentForward)
    if (helper === 'gate-failed') return done.reject(new Error('key_helper_unavailable'))
    if (helper === 'need-passphrase') {
      // Do not drop the remembered passphrase here: the helper can report
      // need-passphrase for a transient/locked-keychain failure, and the
      // permanent store must survive sleep, logout, restart, and updates.
      // A genuinely wrong passphrase is rejected by keys:unlock validation.
      return done.reject(new Error(KEY_PASSPHRASE_REQUIRED))
    }
    if (helper) {
      privateKey = undefined
      passphrase = undefined
      agent = helper
      agentForward = false // never forward the helper: a server must not sign with it
    }
    const keyError = privateKey ? this.keyError(server, privateKey, passphrase, auth) : undefined
    if (keyError) return done.reject(keyError)
    const hostKey = { mismatch: false, refused: false }
    const started = Date.now()
    client.on('ready', () => {
      Object.assign(client, { connectMs: Date.now() - started })
      done.resolve(client as unknown as SshClient)
    })
    client.on('error', error => done.reject(this.connectionError(error, hostKey, auth)))
    // eslint-disable-next-line max-params -- ssh2's callback
    client.on('keyboard-interactive', (_name, _instructions, _lang, prompts, finish) =>
      finish(
        prompts.map(() => (server.authMode === 'key' ? '' : (auth?.password ?? decryptSecret(server.pass) ?? ''))),
      ),
    )
    const address = fixSwappedAddress(server.host ?? '', server.user)
    client.connect({
      host: address.host,
      port: server.port,
      username: address.user,
      password: this.password(server, auth),
      privateKey,
      passphrase,
      agent,
      agentForward,
      tryKeyboard: true,
      ...this.kexAlgorithms(),
      ...weakNetworkConnectOptions(server.fp),
      hostHash: 'sha256',
      // with hostHash set, ssh2 passes the fingerprint string and a verify callback
      hostVerifier: ((fingerprint: string, verify: (ok: boolean) => void) =>
        void this.verifyHost(server, fingerprint, hostKey).then(verify)) as never,
    } as Parameters<Client['connect']>[0])
  }

  /** Why a key cannot be read: a passphrase is needed, or the key is invalid. */
  /**
   * Key isolation: a key *file* is handed to the Rust helper by path; it
   * decrypts and signs there, and ssh2 authenticates through its ssh-agent
   * socket, so the private key never enters Electron. Returns the socket,
   * 'need-passphrase', or undefined for the direct path (vault/cloud keys,
   * agent forwarding, or a key the helper cannot read).
   */
  private async helperSocket(
    server: StoredServer,
    auth: ConnectionAuth | null | undefined,
    passphrase: string | undefined,
    agentForward: boolean,
  ): Promise<string | 'need-passphrase' | 'gate-failed' | undefined> {
    const gate = this.deps.gateSignatures?.() === true
    if (auth?.privateKey || agentForward) return undefined
    if (server.authMode === 'password' || !server.key || !fs.existsSync(server.key)) return undefined
    if (!this.deps.keyHelper) return gate ? 'gate-failed' : undefined
    const helper = await this.deps.keyHelper.socketFor(server.key, passphrase, gate)
    if ('socket' in helper) return helper.socket
    if (helper.error === 'need-passphrase' || helper.error === 'bad-passphrase') return 'need-passphrase'
    // With the biometric gate on, falling back to direct key handling would
    // sign without Touch ID. Fail closed instead.
    if (gate) return 'gate-failed'
    console.warn(`key-helper unavailable (${helper.error}); falling back to direct key handling`)
    return undefined
  }

  private keyError(
    server: StoredServer,
    privateKey: string | Buffer,
    passphrase: string | undefined,
    auth: ConnectionAuth | null | undefined,
  ): Error | undefined {
    const parsed = sshUtils.parseKey(privateKey, passphrase)
    if (!(parsed instanceof Error)) return undefined
    if (auth) return new Error(auth.keyError || 'invalid_key')
    if (UNSUPPORTED_KEY_TYPE.test(parsed.message)) return new Error(this.deps.t('keys.unsupported_type'))
    if (!/encrypted|passphrase|decrypt|integrity check/i.test(parsed.message)) return parsed
    this.passphrases.delete(server.key || 'cloud:' + server.id)
    return new Error(KEY_PASSPHRASE_REQUIRED)
  }

  private connectionError(
    error: Error,
    hostKey: { mismatch: boolean; refused: boolean },
    auth: ConnectionAuth | null | undefined,
  ): Error {
    if (hostKey.refused) return new Error(this.deps.t('hostkey.refused'))
    if (hostKey.mismatch) return new Error(this.deps.t('err.hostkey'))
    if (auth) return new Error(auth.error || 'connection_failed')
    if (
      this.deps.strictPostQuantumKex?.() &&
      /no matching key exchange|key exchange.*no match|unsupported.*kex/i.test(error.message)
    )
      return new Error(this.deps.t('err.strict_pq_kex'))
    return error
  }

  /**
   * First connect: the user confirms the fingerprint before anything is
   * trusted or saved. A known fingerprint passes silently; a changed one is
   * refused. Rejecting the prompt refuses the connection and saves nothing.
   */
  private async verifyHost(
    server: StoredServer,
    fingerprint: string,
    hostKey: { mismatch: boolean; refused: boolean },
  ): Promise<boolean> {
    const decision = hostKeyDecision(server.fp, fingerprint)
    if (decision === 'known') return true
    if (decision === 'changed') {
      hostKey.mismatch = true
      return false
    }
    const promptKey = server.id + '\n' + fingerprint
    let prompt = this.hostKeyPrompts.get(promptKey)
    if (!prompt) {
      prompt = this.deps.confirmHostKey(server, fingerprint).catch(() => false)
      this.hostKeyPrompts.set(promptKey, prompt)
      void prompt.finally(() => this.hostKeyPrompts.delete(promptKey))
    }
    if (!(await prompt)) {
      hostKey.refused = true
      return false
    }
    if (server.fp && server.fp !== fingerprint) {
      hostKey.mismatch = true
      return false
    }
    const previousFp = server.fp
    server.fp = fingerprint
    try {
      const extension = this.deps.extension()
      if (extension.owns(server.id)) extension.saveCredentials(server, { fp: fingerprint })
      else this.deps.persistServers()
    } catch {
      server.fp = previousFp
      hostKey.mismatch = true
      return false
    }
    return true
  }
}
