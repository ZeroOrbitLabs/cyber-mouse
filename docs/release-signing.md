# Signing the macOS releases

Cyber Mouse publishes **macOS universal builds only** (one DMG/ZIP for Apple
Silicon and Intel). Builds are signed in CI with a stable **self-signed**
identity, `Cyber Mouse Signing`, imported from the repository secrets
`CYBER_MOUSE_SIGN_P12` / `CYBER_MOUSE_SIGN_PASSWORD` by
`.github/workflows/main.yml`. The stable identity keeps the macOS Keychain
"Always Allow" decision (and therefore remembered passphrases) working across
updates.

This is **not** an Apple Developer ID certificate and the app is **not
notarized**: macOS may block the first launch, so use **right-click → Open →
Open**, or run once:

```sh
xattr -dr com.apple.quarantine "/Applications/Cyber Mouse.app"
```

There is no Mac App Store edition and no Homebrew cask for Cyber Mouse.
Every release ships `SHA256SUMS.txt`; see
[release-verification.md](release-verification.md).
