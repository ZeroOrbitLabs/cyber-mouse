// Tunnel definitions and the open payloads a few channels still carry.

export type Payload = Record<string, unknown>

export type TunnelType = 'local' | 'remote' | 'dynamic'

/** a port forwarding of an SSH server: -L (local), -R (remote) or -D (dynamic, SOCKS5) */
export interface TunnelDef {
  id: string
  serverId: string
  type: TunnelType
  name: string
  bindHost: string
  /** 0: a free port chosen when it starts */
  bindPort: number
  destHost?: string
  destPort?: number
  /** started when the server opens */
  auto: boolean
}

export type TunnelDraft = Omit<TunnelDef, 'id' | 'bindPort' | 'destPort'> & {
  id?: string
  bindPort: string | number
  destPort?: string | number
}

export interface TunnelStatus {
  id: string
  serverId: string
  state: 'starting' | 'active' | 'error' | 'stopped'
  error: string | null
  connections: number
  boundPort: number | null
}

export interface TunnelList {
  defs: TunnelDef[]
  states: TunnelStatus[]
  /** the tunnel just saved */
  id?: string
}
