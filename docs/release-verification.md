# Verifying a Cyber Mouse release

Cyber Mouse (this fork) publishes macOS universal builds (arm64 + x64) on
[GitHub Releases](https://github.com/c6w67s9zjr-star/cyber-mouse/releases).
Every release from v2.4.0 on ships a `SHA256SUMS.txt` next to the assets.

## Checksums (SHA-256)

Download the asset and `SHA256SUMS.txt` into the same folder, then:

```sh
shasum -a 256 -c SHA256SUMS.txt --ignore-missing   # macOS
sha256sum -c SHA256SUMS.txt --ignore-missing       # Linux
```

Each downloaded file must report `OK`. If a file reports `FAILED`, delete it
and download again — do not open it. A matching checksum proves the file you
got is byte-for-byte the file that was published; it does not by itself prove
who published it, so only download from the releases page above.

Maintainers generate the file with:

```sh
npm run release:checksums                 # hashes dist/ artifacts -> dist/SHA256SUMS.txt
node tools/release-checksums.js --verify dist/SHA256SUMS.txt
```

and upload `SHA256SUMS.txt` with the assets
(`gh release upload <tag> dist/SHA256SUMS.txt --clobber`).

## Signing notes (read before first launch)

- **This fork has no Apple Developer ID.** The macOS builds are **unsigned**
  (ad-hoc signature only, `CSC_IDENTITY_AUTO_DISCOVERY=false` in CI) and are
  **not notarized**. This differs from upstream Cyberdog, whose releases are
  signed and notarized — see [release-signing.md](release-signing.md) for how
  that setup works if a Developer ID is ever added here.
- Because of that, macOS Gatekeeper will warn on first launch. Verify the
  checksum first (above), then right-click the app and choose **Open**, or
  remove the quarantine flag yourself:
  `xattr -dr com.apple.quarantine "/Applications/Cyber Mouse.app"`.
- `codesign --verify` will only confirm the ad-hoc signature is intact; it
  cannot tie the build to a named developer. The checksum + the GitHub
  release page are the trust anchor for this fork.
- Rebuilding/reinstalling an unsigned build changes the app's code identity,
  so macOS may ask again for Keychain access after an update, and stored key
  passphrases may need to be re-entered once (see [FORK.md](../FORK.md)).

## Automating checksums in CI

The release workflow lives only on GitHub (the maintainer token used from the
build VM has no `workflow` scope, so workflow files cannot be pushed from
there). To have CI attach checksums automatically, add this step to
`.github/workflows/build-mac-universal.yml` after the build step, via the
GitHub web editor:

```yaml
      - name: Checksums
        run: node tools/release-checksums.js --out dist/SHA256SUMS.txt dist/*.dmg dist/*.zip
```

and add `dist/SHA256SUMS.txt` to both the `upload-artifact` paths and the
`gh release upload` line. Until then, checksums are generated and uploaded
manually per release with the commands above.

## Stable signing identity in CI (makes Keychain "Always Allow" stick)

Ad-hoc signed builds are identified by their binary hash, and recent macOS
does not persist Keychain "Always Allow" for them. A stable self-signed
code-signing certificate fixes that without an Apple Developer ID
(Gatekeeper still warns on first launch; the checksum remains the trust
anchor). The identity already exists as repository secrets
`CYBER_MOUSE_SIGN_P12` (base64 .p12, CN "Cyber Mouse Signing") and
`CYBER_MOUSE_SIGN_PASSWORD`. To use it, add these steps to the workflow via
the GitHub web editor, before the build step:

```yaml
      - name: Import stable signing identity
        env:
          SIGN_P12: ${{ secrets.CYBER_MOUSE_SIGN_P12 }}
          SIGN_PASSWORD: ${{ secrets.CYBER_MOUSE_SIGN_PASSWORD }}
        run: |
          echo "$SIGN_P12" | base64 --decode > /tmp/identity.p12
          security create-keychain -p ci build.keychain
          security default-keychain -s build.keychain
          security unlock-keychain -p ci build.keychain
          security import /tmp/identity.p12 -k build.keychain -P "$SIGN_PASSWORD" -T /usr/bin/codesign
          security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k ci build.keychain
          echo "CYBER_MOUSE_SIGN_IDENTITY=Cyber Mouse Signing" >> "$GITHUB_ENV"
```

Until then, releases stay ad-hoc signed and
`tools/macos-stable-sign.sh` re-signs the installed app locally.

## Signed SHA256SUMS (Ed25519, from v2.5.2)

`SHA256SUMS.txt` is signed with the maintainer's Ed25519 update key
(`SHA256SUMS.txt.sig`, base64). The public key is embedded in the app
(`src/main/features/updates/update-signature.ts`); the in-app manual update
download verifies the signature and the package hash before opening it, so a
compromised GitHub account alone cannot swap the package. Maintainers sign
with:

```sh
node tools/sign-release.js dist/SHA256SUMS.txt /path/to/update-signing-key.pem
gh release upload <tag> dist/SHA256SUMS.txt dist/SHA256SUMS.txt.sig --clobber
```

The private key never lives in the repo. For CI, store its PEM text as the
repository secret `CYBER_MOUSE_UPDATE_KEY` and add, after the build step
(before the release upload, and add both files to the upload paths):

```yaml
      - name: Checksums and signature
        env:
          CYBER_MOUSE_UPDATE_KEY: ${{ secrets.CYBER_MOUSE_UPDATE_KEY }}
        run: |
          node tools/release-checksums.js --out dist/SHA256SUMS.txt dist/*.dmg dist/*.zip
          node tools/sign-release.js dist/SHA256SUMS.txt
```

Until the workflow is edited via the GitHub web editor (the build VM token
has no `workflow` scope) and the secret is added, checksums and the signature
are generated and uploaded manually per release.
