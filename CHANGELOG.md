# Changelog

All notable changes to Cyber Mouse (this fork) are documented here.

## 2.5.22 — 2026-12-28

- **Fixed: servers load after biometric unlock.** Startup no longer requests the server/saved-path lists while the app is locked (the main process refuses them, which left an empty sidebar after a successful unlock); the lists and session restore now load once unlock succeeds, and a load failure is shown instead of a silent empty list. Existing servers, keys and remembered passphrases are untouched.

## 2.5.21 — 2026-12-27

- **Fixed: encrypted age backup and Test connection work again.** Their IPC handlers were lost in an earlier removal; both are restored with closed guards (passphrase and scrypt/age parameter validation, payload caps, full validation before any write, atomic writes, imported trust/routing stripped). Test connection is a direct SSH+SFTP check with real cancellation, no bastion.
- **Removed completely: ZIP import/export and importing servers from other clients**, including their UI, IPC channels, readers and the `adm-zip` dependency. The age backup is the only configuration transfer format.
- **Fixed: configuration durability.** Writes are atomic (temp + fsync + rename); corrupt files are preserved/quarantined and reported, never silently deleted or reset; reseal writes only what needs it; settings, database logins, log favorites and sync pairs are sealed and atomic.
- **Fixed: host-key pinning.** Editing a server keeps its pin; pins live on this machine only, a host/port change resets a pin only with explicit confirmation, and a fingerprint from a configuration folder or backup never suppresses the prompt.
- **Fixed: biometric app lock fails closed** and is enforced in the main process (sensitive IPC refused while locked). It is a session/UI barrier, not protection against access to the unlocked macOS account.
- **Fixed: shared-folder injection.** Item ids are validated with path containment, plaintext is refused after each store's one-time migration, and a legacy `servers.json` no longer overrides an existing folder. Sealing gives confidentiality, not freshness or authorship.
- **Fixed: SSH/SFTP safety.** Removed server types are refused by the terminal too; the biometric gate cannot be bypassed via agent forwarding; transfer file modes are preserved; SFTP/exec calls time out; closing a tunnel mid-connect leaves no orphan session; strict post-quantum mode (off by default) never reuses a classical-kex session and has no classical fallback while on; Windows `cd` quoting, local recursive chmod symlink handling and archive extraction overwrite are fixed.
- **Build/release:** CI runs format, lint, typecheck and tests before building, generates `SHA256SUMS.txt`, and publishes tag releases from the same artifacts; the key helper build is fatal and both architectures are verified inside the packaged universal app. macOS universal only, stable self-signed identity, no Apple Developer ID, not notarized. Dead Linux/Windows/MAS targets and scripts are removed.
- Existing servers, keys and remembered passphrases are untouched. Remembered passphrases still persist until the explicit Forget action.

## 2.5.20 — 2026-12-20

- **Weak-network SSH stability:** sessions now tolerate 90 seconds of silence (keepalive every 15s, 6 unanswered) instead of 45, and known-host handshakes get 30 seconds instead of 15. Timing only — no protocol, cipher or auth setting is forced, so this cannot lock anyone out; a truly dead peer is simply detected later.
- **Host-key prompt hardening:** a first-connect prompt is bound to the exact fingerprint shown; concurrent connections cannot trust a different key, and a failed save no longer leaves the key trusted in memory.
- **Biometric gate fails closed:** if Touch ID gating is on and the key helper is unavailable, direct-key signing is refused instead of falling back to ungated key handling.
- **Connection setup errors** now reject cleanly instead of hanging; missing key files no longer crash the bastion path; config identity writes are atomic with fsync.

## 2.5.19 — 2026-12-20

- **Hybrid secret encryption on macOS:** stored secrets now use X25519 + ML-KEM-768 hybrid envelope encryption (HKDF-SHA-512, AES-256-GCM data). The private identity is in a mode-600 file in the app data folder — a temporary home until it can live on a YubiKey/PIV token. Hybrid protects captured files against future quantum decryption; it does not stop another process running as the same user from reading the identity file. Existing Keychain and 2.5.18 secrets migrate automatically; remembered passphrases still persist until Forget.

## 2.5.18 — 2026-12-20

- **Removed FTP/FTPS, WebDAV and SMB.** SSH / SFTP is the only server type now. Saved servers of the removed types are preserved in data, display in the list, and fail to connect/edit with a clear removed-type error; they are never silently deleted. FTP/WebDAV entries are skipped on import.
- **Fixed the macOS Keychain password prompt on every launch.** The self-signed release identity has no Apple Team ID, so macOS does not persist "Always Allow" for the safeStorage item. Secrets on macOS now use a local AES-256-GCM key in a mode-600 file in the app data folder and never prompt; existing Keychain-encrypted secrets decrypt once (one last prompt) and migrate automatically. Remembered passphrases still persist until Forget.
- **Documentation cleanup**: README, README.fr.md, site/ marketing and comparison pages, and docs/ no longer claim removed features (cloud storage backends, secret vaults, sign-in/teams, updater, Transfers panel, quick actions, built-in editor, bastions, Behavior/Options/Need help, import/export configuration, VS Code SSH config import). No app changes.

## 2.5.17 — 2026-12-18

- **Terminal log retention cap** (30 days / 200 files / 100 MiB, oldest first, automatic cleanup on session start; open logs and non-log files untouched).
- **Removed cloud storage backends**: S3, Azure Blob, Azure Files, Dropbox, OneDrive and Google Drive, including OAuth/Entra sign-in, editor fields, presets and import mappings (cloud entries are skipped on import). Saved servers of removed types are preserved in data, display in the list, and fail to connect/edit with a clear "removed in Cyber Mouse 2.5.17" error; nothing is silently connected as WebDAV.
- **Flaky-test hardening**: security and post-quantum SSH tests carry explicit timeouts instead of the 5 s default.
- Existing servers, keys and remembered passphrases are untouched.

## 2.5.16 — 2026-12-18

- **Removed Behavior, Options and Need help from the server editor.** Stored launch preferences (auto-terminal, terminal log, agent forwarding), website, download folder, tags and proxy fields are preserved in existing data but are no longer editable in the editor.
- **Removed Import/Export configuration** from the welcome screen and sidebar, including the configuration ZIP import/export IPC.
- **Removed the VS Code SSH config import source** from the welcome screen and import menu.
- Existing servers, keys and remembered passphrases are untouched.

## 2.5.15 — 2026-12-18

- **Strict post-quantum key exchange** (Settings, off by default): when on, connections offer only `mlkem768x25519-sha256` and fail with a clear error on servers without it, instead of falling back to classical key exchange. Off keeps the previous prefer-post-quantum behavior.
- **Removed sign-in/sign-up and cloud accounts**, teams and invitations.
- **Removed secret vaults.**
- **Removed the in-app updater** and What's new tab; update by downloading a new release.
- **Removed the Transfers panel and copy-to-server**; explorer download/upload and folder sync remain.
- **Removed quick actions.**
- **Removed the built-in code editor** (Monaco); files open in their application, and the database SQL box is a plain text field.
- Existing servers, keys and remembered passphrases are untouched by the removals.


## 2.5.14 — 2026-12-18

- Removed the Slow-network accelerator completely: it broke SSH connections on slow links. Connections use the standard keepalive and handshake settings again.
- Fixed remembered SSH key passphrases being lost: they are now stored permanently and survive quitting the app, macOS log out, Mac restart, sleep/wake, and app updates. Only the explicit Forget action deletes them.
- Fixed passphrase store corruption handling with encrypted primary and backup copies, generations, and atomic writes; a temporary Keychain error no longer clears passphrases.
- Fixed Keychain prompts returning after updates by signing macOS builds with a stable identity in CI.
- macOS universal only: one DMG/ZIP for Apple Silicon and Intel.

Older release notes are in the [README](README.md#release-notes) and in `src/shared/changelog.json` ().

Contributors: Muse (implementation) and Claude (independent review, GO verdict).
