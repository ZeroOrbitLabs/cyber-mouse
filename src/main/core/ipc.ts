// Registers the main process's side of the IPC contract with checked types.
// Every call is checked against the trusted sender, the biometric app lock
// (sensitive channels are refused while locked), and a coarse argument-size
// cap so a compromised renderer cannot exhaust memory with one invoke.
import { ipcMain, type IpcMainEvent } from 'electron'
import type { InvokeArgs, InvokeChannel, InvokeResult, SendArgs, SendChannel } from '@shared/ipc/contract'

export type Handler<C extends InvokeChannel> = (
  ...args: InvokeArgs<C>
) => InvokeResult<C> | Promise<Awaited<InvokeResult<C>>>

/** The one window allowed to call IPC; set when the main window is created. */
let trustedSenderId: number | undefined
export function trustSender(webContentsId: number): void {
  trustedSenderId = webContentsId
}

/** The app lock gate; set by the composition root. */
let lockGate: ((channel: string) => void) | undefined
export function setLockGate(gate: (channel: string) => void): void {
  lockGate = gate
}

function checkSender(event: { sender: { id: number }; senderFrame?: { parent: unknown } | null }): void {
  if (trustedSenderId === undefined || event.sender.id !== trustedSenderId)
    throw new Error('IPC from an untrusted sender')
  if (event.senderFrame && event.senderFrame.parent !== null) throw new Error('IPC from a subframe')
}

/** Coarse bounds on IPC arguments: total nodes, string length, array length, depth. */
export const IPC_MAX_NODES = 100_000
export const IPC_MAX_STRING = 1_000_000
export const IPC_MAX_ARRAY = 10_000

export function checkArgCaps(args: unknown[]): void {
  let nodes = 0
  const walk = (value: unknown, depth: number): void => {
    if (++nodes > IPC_MAX_NODES) throw new Error('IPC arguments too large')
    if (depth > 12) throw new Error('IPC arguments nested too deeply')
    if (typeof value === 'string') {
      if (value.length > IPC_MAX_STRING) throw new Error('IPC argument string too long')
    } else if (Array.isArray(value)) {
      if (value.length > IPC_MAX_ARRAY) throw new Error('IPC argument array too long')
      for (const item of value) walk(item, depth + 1)
    } else if (value && typeof value === 'object') {
      for (const item of Object.values(value)) walk(item, depth + 1)
    }
  }
  for (const arg of args) walk(arg, 0)
}

/** Answers ipcRenderer.invoke(channel, ...args). */
export function handle<C extends InvokeChannel>(channel: C, handler: Handler<C>): void {
  ipcMain.handle(channel, (event, ...args) => {
    checkSender(event)
    lockGate?.(channel)
    checkArgCaps(args)
    return handler(...(args as InvokeArgs<C>))
  })
}

/** Receives ipcRenderer.send(channel, ...args); the event gives access to the sender (native drag). */
export function listen<C extends SendChannel>(
  channel: C,
  listener: (event: IpcMainEvent, ...args: SendArgs<C>) => void,
): void {
  ipcMain.on(channel, (event, ...args) => {
    checkSender(event)
    try {
      lockGate?.(channel)
    } catch {
      return // locked: one-way messages are dropped, never thrown into main
    }
    checkArgCaps(args)
    listener(event, ...(args as SendArgs<C>))
  })
}
