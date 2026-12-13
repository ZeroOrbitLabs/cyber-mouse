// macOS : signature ad hoc ("-") du .app avant la création du .dmg.
// Sans certificat Apple, une app arm64 téléchargée (quarantaine) serait annoncée « endommagée » ;
// avec la signature ad hoc, macOS propose simplement « Ouvrir quand même ».
const { execFileSync } = require('child_process')
const path = require('path')

exports.default = async ctx => {
  if (ctx.electronPlatformName !== 'darwin') return
  // Release builds pass a real Developer ID identity (dist:mac:signed): electron-builder signs and notarizes them.
  if (ctx.packager.platformSpecificBuildOptions?.identity) return
  // Universal builds pack x64/arm64 into *-temp dirs, merge them, then call
  // afterPack again for the merged app. Signing a slice creates a per-arch
  // _CodeSignature/CodeResources that @electron/universal rejects at merge
  // ("non-binary files to have identical SHAs"), so sign only the final app.
  if (ctx.appOutDir.endsWith('-temp')) return
  const app = path.join(ctx.appOutDir, `${ctx.packager.appInfo.productFilename}.app`)
  execFileSync('codesign', ['--force', '--deep', '--sign', '-', app], { stdio: 'inherit' })
}
