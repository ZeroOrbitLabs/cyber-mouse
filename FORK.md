# Cyber Mouse (Cyberdog fork)

Local fork of https://github.com/pickywawa/cyberdog (MIT). Added: permanent
remembered key passphrases, sealed local configuration, sandbox/IPC
hardening, separate SSH/SFTP sections
and extra colour themes (below).

## What changed (keep this list current; it is the whole diff)

- `src/main/features/keys/passphrase-store.ts` (new): stores passphrases in
  `userData/key-passphrases.json` as one blob encrypted via `core/secrets`
  (on macOS: ML-KEM-768+X25519 hybrid, private identity in a mode-600 local
  file `userData/secret-identity.json` — NOT the login Keychain; see
  `core/secrets.ts` for why), file mode 600, atomic rename. Nothing is ever
  written in clear.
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
  Identity private keys are wrapped by the secret store in
  `userData/config-identity.json` (mode 600; on macOS the wrapping identity
  is the mode-600 local file above, not the Keychain). Secrets use
  ML-KEM-768+X25519, the configuration codec ML-KEM-1024+X25519; secret
  blobs are context-bound (`cm3:`) to the server/field they belong to.
  No keychain (or Linux `basic_text`) means no sealing and legacy plaintext
  with a persistent banner; but if a keychain is available and identity
  creation fails, sealing fails closed instead of downgrading to plaintext.
  A custom/shared config folder is sealed too. Plaintext is accepted only
  during each store's one-time migration (registry in userData); afterwards
  plaintext files in the folder are refused, so a folder writer cannot
  inject records. Sealed files that cannot be opened fail closed: load
  error is shown and saving is blocked, never a silent skip/overwrite;
  corrupt files are preserved/quarantined, never deleted. All config writes
  are atomic (temp+fsync+rename); reseal writes only stores that need it.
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
- Slow-network accelerator: removed in 2.5.14 (it broke SSH on slow links).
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
- Security hardening (2.5.3): Electron fuses in `build/fuses.js` (RunAsNode,
  NodeOptions and inspect off, asar integrity + only-load-from-asar), OSC 52
  clipboard read blocked / write confirmed, openExternal http/https only,
  SFTP download traversal and symlink escape refused, configuration sealed
  in custom/shared/cloud folders too, persistent plaintext banner when no
  keychain. Stale SSH_AUTH_SOCK no longer kills connections.
- Keychain prompts (2.5.0, permanent in 2.5.14): on macOS secrets no longer
  use the login Keychain at all (hybrid identity file above); only legacy
  safeStorage blobs touch it, once, while migrating to the bound format.
  Remembered passphrases are one encrypted blob (v2, legacy migrated,
  encrypted `.bak` copy, fsynced atomic writes). A failed/corrupt read never
  overwrites stored passphrases. Remembered passphrases
  survive app close, macOS logout, restart, and update; only the explicit
  forget action deletes them. Root cause of "Always Allow" not sticking:
  ad-hoc signing (no Developer ID) — its designated requirement is tied to
  that build, so macOS cannot track the app identity across updates.
  `build/afterPack.js` therefore requires `CYBER_MOUSE_SIGN_IDENTITY` in CI
  (stable self-signed identity in CI secrets CYBER_MOUSE_SIGN_P12 /
  CYBER_MOUSE_SIGN_PASSWORD, imported by `.github/workflows/main.yml`);
  ad-hoc remains only for local builds. `tools/macos-stable-sign.sh`
  re-signs an already installed ad-hoc app on the owner's Mac.
- Host key confirmation (2.4.0): first connect shows the SHA-256 fingerprint
  and asks before trusting/saving; changed keys are refused. Trusted pins
  live in `userData/hostkey-pins.json` on this machine only — a fingerprint
  arriving with the configuration folder never suppresses the prompt.
  Editing a server keeps its pin; only a host/port change with explicit
  confirmation resets it. Agent forwarding stays off by default (per-server
  opt-in only, as upstream).
- Biometric app lock: `security:*` handlers exist, the lock engages before
  any await and fails closed, and the main process refuses sensitive IPC
  while locked. Recovery if authentication is impossible: quit, set
  `"biometricLock": false` in `userData/settings.json`, relaunch.
- Encrypted backup is the only transfer format: the plain ZIP
  import/export and `config-bundle` were removed and must not return.
  Test connection is a direct SSH+SFTP check (no bastion).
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

- Removed features (2.5.15–2.5.17): sign-in/sign-up and cloud accounts,
  teams/invitations, secret vaults, in-app updater and What's new, Transfers
  panel and copy-to-server, quick actions, built-in Monaco editor,
  bastion/jump-host routing, Behavior/Options/Need help in the server editor,
  Import/Export configuration, VS Code SSH config import, and the S3, Azure,
  Dropbox, OneDrive and Google Drive backends. Saved servers of removed types
  are preserved and listed but fail to connect/edit with a clear error.
  Terminal log retention cap: 30 days / 200 files / 100 MiB.
  Docs, README.fr.md and site/ were cleaned of claims for these features.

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
open "dist/mac-universal/Cyber Mouse.app"   # or install the .dmg from dist/
```

The build is unsigned (no Apple Developer identity): first launch may need
right-click → Open, or `xattr -dr com.apple.quarantine "/Applications/Cyber Mouse.app"`.
Note: local unsigned/ad-hoc rebuilds change the app's code identity, so
macOS may ask again for Keychain access ("Cyber Mouse Safe Storage").
Release CI must use the stable signing identity; it now fails instead of
publishing an ad-hoc build that would break passphrase persistence.
