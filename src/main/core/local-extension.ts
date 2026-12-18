// Local-only extension: account sign-in/sign-up, teams and secret vaults were removed in 2.5.15.
// Everything lives in the local configuration; nothing is owned by a cloud workspace.
import type { WorkspaceExtension } from './extension'

export function createLocalExtension(): WorkspaceExtension {
  const gone = () => {
    throw new Error('Cloud workspaces and secret vaults were removed in Cyber Mouse 2.5.15.')
  }
  return {
    init: () => undefined,
    refresh: async () => undefined,
    servers: () => [],
    groups: () => [],
    actions: () => [],
    paths: () => [],
    owns: () => false,
    resolveServer: async () => gone(),
    openConnection: async () => gone(),
    connectionAuth: async () => null,
    saveCredentials: () => undefined,
    handlesServerData: () => false,
    saveServer: () => gone(),
    removeServer: () => gone(),
    updateServer: () => gone(),
    routeAsset: async () => false,
    finishAssetMove: async () => undefined,
    updateGroup: () => false,
    deleteAsset: async () => false,
    resolveAction: async () => '',
  }
}
