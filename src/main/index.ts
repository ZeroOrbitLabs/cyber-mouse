// Cyber Mouse's main process: the application's lifecycle. The services and features are assembled in app.ts.
import { app, session } from 'electron'
import { createContext, registerFeatures } from './app'
import { handleAppProtocol, registerAppScheme } from './core/app-protocol'
import * as configPath from './core/config-path'
import { createMainWindow, installMenu } from './core/main-window'
import * as paths from './core/paths'

// the renderer runs sandboxed (also set per-window in main-window.ts)
app.enableSandbox()
// the interface loads over this scheme, not file:// (see core/app-protocol.ts)
registerAppScheme()
app.setName('Cyber Mouse')
// the data location stays the same whatever the application bundle and its version
configPath.initializeUserData(app)

// Single instance first: a second process must quit before it registers
// features, loads/migrates passphrases, or touches any store.
if (!app.requestSingleInstanceLock()) {
  app.quit()
} else {
  const ctx = createContext({
    isMac: process.platform === 'darwin',
    isWin: process.platform === 'win32',
    // process.mas: the sandboxed build, with no access outside its container except files the user picks
    isMas: !!process.mas,
  })
  const features = registerFeatures(ctx)
  app.on('second-instance', (_event, argv) => features.receiveInvite(argv))

  void app.whenReady().then(() => {
    // deny-by-default: the UI needs no camera/mic/geolocation/notifications;
    // Electron otherwise approves permission requests by default
    session.defaultSession.setPermissionRequestHandler((_wc, _permission, callback) => callback(false))
    session.defaultSession.setPermissionCheckHandler(() => false)
    handleAppProtocol(paths.rendererDir())
    features.onReady()
    if (!app.isPackaged) app.dock?.setIcon(paths.devIcon())
    installMenu(ctx)
    createMainWindow(ctx, () => features.onWindowLoaded())
  })

  app.on('will-quit', () => features.onQuit())
  app.on('window-all-closed', () => app.quit())
}
