// sudo on a connected server: the saved password goes on stdin (never on the command line), `sudo -n` otherwise.
import type { Connection } from './connections'
import { decryptSecret, secretContext } from './secrets'
import { sudoWith, type Sudo } from './shell'

export const sudoOf = (connection: Connection): Sudo =>
  sudoWith(connection.server && decryptSecret(connection.server.pass, secretContext.serverPass(connection.server.id)))
