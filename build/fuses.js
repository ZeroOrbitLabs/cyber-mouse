// Electron fuses: harden the shipped binary so a local process cannot run it
// as Node (ELECTRON_RUN_AS_NODE) with the app's Keychain identity, inject
// Node options/inspect, or load tampered app code outside the asar.
const path = require('path')
const { flipFuses, FuseVersion, FuseV1Options } = require('@electron/fuses')

const FUSE_CONFIG = {
  version: FuseVersion.V1,
  strictlyRequireAllFuses: true,
  [FuseV1Options.RunAsNode]: false,
  [FuseV1Options.EnableCookieEncryption]: true,
  [FuseV1Options.EnableNodeOptionsEnvironmentVariable]: false,
  [FuseV1Options.EnableNodeCliInspectArguments]: false,
  [FuseV1Options.EnableEmbeddedAsarIntegrityValidation]: true,
  [FuseV1Options.OnlyLoadAppFromAsar]: true,
  [FuseV1Options.LoadBrowserProcessSpecificV8Snapshot]: false,
  [FuseV1Options.GrantFileProtocolExtraPrivileges]: false,
  [FuseV1Options.WasmTrapHandlers]: true,
}

/** The Electron binary inside a packaged app directory. */
function electronBinary(ctx) {
  const name = ctx.packager.appInfo.productFilename
  if (ctx.electronPlatformName === 'darwin')
    return path.join(ctx.appOutDir, `${name}.app`, 'Contents', 'MacOS', name)
  if (ctx.electronPlatformName === 'win32') return path.join(ctx.appOutDir, `${name}.exe`)
  return path.join(ctx.appOutDir, name)
}

async function applyFuses(ctx) {
  await flipFuses(electronBinary(ctx), FUSE_CONFIG)
}

module.exports = { applyFuses, electronBinary, FUSE_CONFIG }
