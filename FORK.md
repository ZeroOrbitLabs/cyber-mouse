# Cyber Mouse (Cyberdog fork)

Local fork of https://github.com/pickywawa/cyberdog (MIT). Added: opt-in
remembered key passphrases, sealed local configuration, sandbox/IPC
hardening, separate SSH/SFTP sections, a slow-network accelerator
and extra colour themes (below).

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
  "Remember in the system keychain" checkbox (ticked by default since
  2.5.0; unlocking never deletes a remembered passphrase — forgetting is
  the explicit button below).
- `src/renderer/src/features/ssh-keys/keys-state.ts`, `KeysPanel.vue`:
  "Forget remembered passphrases" button in the SSH keys panel.
- `src/shared/i18n/locales/en.json`: two strings (other locales fall back).
- `test/unit/main/passphrase-store.test.ts` (new): store round-trip, mode
  600, keychain-unavailable refusal, forget.

- `src/main/core/config-crypto.ts` (new): the local configuration (servers,
  actions, groups, saved paths) is sealed at rest. ML-KEM is a KEM, not a
  cipher, so this is KEM-DEM: ML-KEM-1024 + X25519 shared secrets combined
  with HKDF-SHA-512, AES-256-GCM per file, AAD bound to the file's place.
  Identity private keys are wrapped by the OS keychain in
  `userData/config-identity.json` (mode 600); no keychain (or Linux
  `basic_text`) means no sealing and legacy plaintext. A custom/shared
  config folder stays plaintext so other machines can read it (sealed files
  copied there open here and rewrite plain). Sealed files that cannot be
  opened fail closed: load error is shown and saving is blocked, never a
  silent skip/overwrite. Plaintext files are re-sealed on the first load.
  **Do not downgrade** to a build without sealing: sealed `.json` files
  would be misread and deleted by older code.
- Sandbox/IPC: `app.enableSandbox()`, hardened `webPreferences`
  (sandbox, contextIsolation, no nodeIntegration), IPC accepted only from
  the main window's main frame.
- No auto-lock (removed in 2.4.0 at the owner's request): remembered
  passphrases load at start and stay for the session, like Termius.
- SSH / SFTP sections (2.4.0): a server tab has separate SFTP and SSH
  sections (segmented switch; SSH is full-height), and each server row has
  explicit SFTP and SSH buttons. One multiplexed connection underneath.
- Slow-network accelerator (2.4.0, Settings > Servers, off by default):
  SSH compression (zlib@openssh.com), fast AEAD ciphers first, TCP_NODELAY,
  5s keepalives tolerating 6 misses, 30s handshake timeout. Applies to new
  connections. Compression helps text/listings, not compressed files.
- Colour themes (2.4.0): rose, peach, ocean, nord, solarized, mono added.
- Terminal themes (2.5.0): catppuccin, gruvbox, tokyonight, onedark, ayu,
  synthwave, matrix, paper, each with a full ANSI palette
  (--term-black … --term-bright-white, read by terminalColors()).
- Encrypted backup (2.5.0, age since 2.5.2, Settings > General): full
  configuration incl. decrypted secrets and key passphrases, standard age
  passphrase file (scrypt logN 18, padded to 16 KiB buckets, neutral
  `backup.age` name; legacy AES-256-GCM backups still import). Import guard
  strips host-key pins, agent forwarding and proxy/jump routing and shows
  dangerous diffs for confirmation. Device-owner authentication gates
  export/import on macOS (Touch ID, else account password); it is an
  authentication prompt only — the passphrase is the encryption secret.
- Security hardening (2.5.2): Electron fuses in `build/fuses.js` (RunAsNode,
  NodeOptions and inspect off, asar integrity + only-load-from-asar), OSC 52
  clipboard read blocked / write confirmed, openExternal http/https only,
  SFTP download traversal and symlink escape refused, configuration sealed
  in custom/shared/cloud folders too, persistent plaintext banner when no
  keychain. Stale SSH_AUTH_SOCK no longer kills connections.
- Keychain prompts (2.5.0): safeStorage results are cached per session and
  remembered passphrases are one encrypted blob (v2, legacy migrated), so
  each secret touches the Keychain at most once per launch. A failed
  Keychain read never overwrites stored passphrases. Root cause of
  "Always Allow" not sticking: ad-hoc signing (no Developer ID) — recent
  macOS does not persist the grant for a hash-identified app.
  `build/afterPack.js` signs with `CYBER_MOUSE_SIGN_IDENTITY` when set
  (stable self-signed identity in CI secrets CYBER_MOUSE_SIGN_P12 /
  CYBER_MOUSE_SIGN_PASSWORD; workflow snippet in
  docs/release-verification.md), else ad-hoc. `tools/macos-stable-sign.sh`
  re-signs the installed app on the owner's Mac so Always Allow sticks.
- Host key confirmation (2.4.0): first connect shows the SHA-256 fingerprint
  and asks before trusting/saving; changed keys are refused. Agent forwarding
  stays off by default (per-server opt-in only, as upstream).
- `test/unit/main/config-crypto.test.ts` (new): seal/open, tamper and
  wrong-place refusal, identity persistence, fail-closed stores.
- Release checksums/signing notes: `tools/release-checksums.js`
  (`npm run release:checksums`, `--verify` mode) generates `SHA256SUMS.txt`;
  `docs/release-verification.md` documents verification and that this fork's
  macOS builds are unsigned/not notarized (no Apple Developer ID). The CI
  workflow file cannot be pushed from the build VM (token has no `workflow`
  scope), so checksums are uploaded manually per release until the snippet
  in that doc is added via the GitHub web editor. `SECURITY.md` verifying
  section updated to match.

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
