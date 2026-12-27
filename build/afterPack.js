// macOS signing of the .app before the .dmg is made.
//
// Preferred: a STABLE signing identity (env CYBER_MOUSE_SIGN_IDENTITY, the
// name of a code-signing certificate in the build keychain, or the standard
// electron-builder CSC_LINK/CSC_KEY_PASSWORD pair imported by CI). A stable
// certificate makes the designated requirement certificate-based, so macOS
// Keychain "Always Allow" and TCC grants survive updates.
//
// Fallback: ad-hoc signature ("-"). Without it, a quarantined arm64 app is
// reported as "damaged"; with it, macOS offers "Open anyway". But an ad-hoc
// requirement is the binary hash, so recent macOS does not persist
// "Always Allow" for the Keychain item and asks again after every update
// (and, on some versions, every launch).
const { execFileSync } = require('child_process')
const fs = require('fs')
const path = require('path')
const { applyFuses } = require('./fuses')

// Build the Rust key helper for this slice's architecture and place it in
// Contents/Resources/key-helper. Universal builds merge the two Mach-O
// slices with lipo. The helper is the key-isolation boundary, so a build
// failure is fatal: never ship an app that silently falls back to direct
// ssh2 key handling in Electron.
function buildKeyHelper(ctx) {
  const crate = path.join(__dirname, '..', 'native', 'key-helper')
  const resources = path.join(ctx.appOutDir, `${ctx.packager.appInfo.productFilename}.app`, 'Contents', 'Resources')
  const destination = path.join(resources, 'key-helper')
  // universal slice: one architecture; merged app: fat binary via lipo
  const targets = ctx.appOutDir.endsWith('-temp')
    ? [ctx.arch === 3 || ctx.arch === 'arm64' ? 'aarch64-apple-darwin' : 'x86_64-apple-darwin']
    : ['aarch64-apple-darwin', 'x86_64-apple-darwin']
  const built = []
  for (const target of targets) {
    // rustup may be absent when the target is preinstalled; cargo below is
    // the fatal check either way.
    try {
      execFileSync('rustup', ['target', 'add', target], { stdio: 'inherit' })
    } catch {
      // target may already be installed, or rustup may be absent
    }
    execFileSync('cargo', ['build', '--release', '--target', target], { cwd: crate, stdio: 'inherit' })
    const binary = path.join(crate, 'target', target, 'release', 'cyber-mouse-key-helper')
    if (!fs.existsSync(binary) || fs.statSync(binary).size === 0)
      throw new Error(`key-helper: cargo produced no binary for ${target}`)
    built.push(binary)
  }
  fs.mkdirSync(resources, { recursive: true })
  if (built.length === 1) fs.copyFileSync(built[0], destination)
  else execFileSync('lipo', ['-create', ...built, '-output', destination], { stdio: 'inherit' })
  fs.chmodSync(destination, 0o755)
}

// Build the Swift device-owner auth helper (native/auth-helper, native
// LocalAuthentication: Touch ID with account-password fallback) and place
// it in Contents/Resources/auth-helper. Unlike the key helper this one is
// NOT optional: without it the lock screen cannot authenticate, so a build
// failure fails the release instead of shipping a broken unlock.
function buildAuthHelper(ctx) {
  const source = path.join(__dirname, '..', 'native', 'auth-helper', 'main.swift')
  const resources = path.join(ctx.appOutDir, `${ctx.packager.appInfo.productFilename}.app`, 'Contents', 'Resources')
  const destination = path.join(resources, 'auth-helper')
  const targets = ctx.appOutDir.endsWith('-temp')
    ? [ctx.arch === 3 || ctx.arch === 'arm64' ? 'arm64-apple-macosx11.0' : 'x86_64-apple-macosx11.0']
    : ['arm64-apple-macosx11.0', 'x86_64-apple-macosx11.0']
  fs.mkdirSync(resources, { recursive: true })
  const built = targets.map(target => {
    const out = path.join(resources, `auth-helper.${target.split('-')[0]}`)
    execFileSync('swiftc', ['-O', '-target', target, source, '-o', out], { stdio: 'inherit' })
    return out
  })
  if (built.length === 1) fs.renameSync(built[0], destination)
  else {
    execFileSync('lipo', ['-create', ...built, '-output', destination], { stdio: 'inherit' })
    for (const out of built) fs.rmSync(out)
  }
  fs.chmodSync(destination, 0o755)
}

// The packaged universal app must carry both helpers as fat binaries with
// both architectures; a single-arch or missing helper breaks the other
// architecture's key isolation / unlock at run time.
function verifyHelpers(ctx) {
  const resources = path.join(ctx.appOutDir, `${ctx.packager.appInfo.productFilename}.app`, 'Contents', 'Resources')
  for (const name of ['key-helper', 'auth-helper']) {
    const binary = path.join(resources, name)
    if (!fs.existsSync(binary) || fs.statSync(binary).size === 0)
      throw new Error(`${name}: missing from the packaged app (${binary})`)
    fs.accessSync(binary, fs.constants.X_OK)
    const archs = execFileSync('lipo', ['-archs', binary], { encoding: 'utf8' }).trim().split(/\s+/)
    for (const arch of ['arm64', 'x86_64'])
      if (!archs.includes(arch)) throw new Error(`${name}: packaged binary lacks ${arch} (has: ${archs.join(' ')})`)
  }
}

exports.default = async ctx => {
  // fuses first (every platform, every universal slice): flipping changes the
  // binary, so it must happen before signing
  await applyFuses(ctx)
  if (ctx.electronPlatformName !== 'darwin') return
  buildKeyHelper(ctx)
  buildAuthHelper(ctx)
  // No Developer ID / notarization path: the app is self-signed below.
  if (ctx.packager.platformSpecificBuildOptions?.identity)
    throw new Error('mac.identity must stay null: Cyber Mouse is self-signed, without a Developer ID')
  if (!ctx.appOutDir.endsWith('-temp')) verifyHelpers(ctx)
  // Universal builds pack x64/arm64 into *-temp dirs, merge them, then call
  // afterPack again for the merged app. Signing a slice creates a per-arch
  // _CodeSignature/CodeResources that @electron/universal rejects at merge
  // ("non-binary files to have identical SHAs"), so sign only the final app.
  if (ctx.appOutDir.endsWith('-temp')) return
  const app = path.join(ctx.appOutDir, `${ctx.packager.appInfo.productFilename}.app`)
  const identity = process.env.CYBER_MOUSE_SIGN_IDENTITY || '-'
  if (identity === '-' && process.env.CI === 'true')
    throw new Error('CYBER_MOUSE_SIGN_IDENTITY is required in CI: ad-hoc signing breaks macOS Keychain persistence across updates')
  const args = ['--force', '--deep', '--sign', identity]
  // A self-signed identity has no trusted timestamp service; asking for a
  // secure timestamp would fail the build.
  if (identity !== '-') args.push('--timestamp=none')
  args.push(app)
  execFileSync('codesign', args, { stdio: 'inherit' })
}
