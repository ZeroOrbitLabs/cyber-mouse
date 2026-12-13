// Registers the main process's side of the IPC contract with checked types.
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

function checkSender(event: { sender: { id: number }; senderFrame?: { parent: unknown } | null }): void {
  if (trustedSenderId === undefined || event.sender.id !== trustedSenderId)
    throw new Error('IPC from an untrusted sender')
  if (event.senderFrame && event.senderFrame.parent !== null) throw new Error('IPC from a subframe')
}

/** Answers ipcRenderer.invoke(channel, ...args). */
export function handle<C extends InvokeChannel>(channel: C, handler: Handler<C>): void {
  ipcMain.handle(channel, (event, ...args) => {
    checkSender(event)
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
    listener(event, ...(args as SendArgs<C>))
  })
}
