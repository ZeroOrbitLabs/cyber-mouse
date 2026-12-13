# Cyber Mouse (Cyberdog fork) — remembered key passphrases

Local fork of https://github.com/pickywawa/cyberdog (MIT). One feature added:
opt-in persistence of SSH key passphrases so the passphrase is not asked on
every app launch.

## What changed (keep this list current; it is the whole diff)

- `src/main/features/keys/passphrase-store.ts` (new): stores passphrases in
  `userData/key-passphrases.json`, each value encrypted with Electron
  `safeStorage` (macOS Keychain) via the existing `core/secrets` helpers,
  file mode 600, atomic rename. Refuses to store when the keychain is
  unavailable — nothing is ever written in clear.
- `src/main/features/keys/ipc.ts`: on startup, stored passphrases are loaded
  into the session map; `keys:unlock` takes an optional `remember` flag and
  persists after a successful unlock; new `keys:forget-passphrases` handler
  deletes the file and clears the session map.
- `src/shared/ipc/contract.ts`, `src/shared/ipc/channels.ts`: channel added.
- `src/renderer/src/features/servers/credentials.ts`: unlock dialog gains a
  "Remember in the system keychain" checkbox (unticked by default; tick it to
  persist, otherwise the passphrase stays session-only, as upstream).
- `src/renderer/src/features/ssh-keys/keys-state.ts`, `KeysPanel.vue`:
  "Forget remembered passphrases" button in the SSH keys panel.
- `src/shared/i18n/locales/en.json`: two strings (other locales fall back).
- `test/unit/main/passphrase-store.test.ts` (new): store round-trip, mode
  600, keychain-unavailable refusal, forget.

## Syncing a new upstream release

```bash
git remote add upstream https://github.com/pickywawa/cyberdog.git   # once
git fetch upstream
git merge upstream/main        # resolve conflicts only in the files above
npm ci && npm run check        # format, lint, typecheck, tests
npm run dist:mac               # build the macOS app into dist/
```

## Build on macOS (Apple Silicon)

```bash
cd cyberdog
npm ci
npm run dist:mac
open dist/mac-arm64/Cyberdog.app   # or install the .dmg from dist/
```

The build is unsigned (no Apple Developer identity): first launch may need
right-click → Open, or `xattr -dr com.apple.quarantine /Applications/Cyberdog.app`.
Note: rebuilding unsigned changes the app's code identity, so macOS may ask
again for Keychain access ("Cyberdog Safe Storage") after an update, and in
the worst case stored passphrases become unreadable and must be re-entered
once (unreadable entries are pruned automatically).
