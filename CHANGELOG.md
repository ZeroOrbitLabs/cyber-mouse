# Changelog

All notable changes to Cyber Mouse (this fork) are documented here.

## 2.5.14 — 2026-12-18

- Removed the Slow-network accelerator completely: it broke SSH connections on slow links. Connections use the standard keepalive and handshake settings again.
- Fixed remembered SSH key passphrases being lost: they are now stored permanently and survive quitting the app, macOS log out, Mac restart, sleep/wake, and app updates. Only the explicit Forget action deletes them.
- Fixed passphrase store corruption handling with encrypted primary and backup copies, generations, and atomic writes; a temporary Keychain error no longer clears passphrases.
- Fixed Keychain prompts returning after updates by signing macOS builds with a stable identity in CI.
- macOS universal only: one DMG/ZIP for Apple Silicon and Intel.

Older release notes are in the [README](README.md#release-notes) and in `src/shared/changelog.json` (shown in the app's What's new tab).

Contributors: @ZeroOrbitLabs (project owner/maintainer), Muse (implementation) and Claude (independent review, GO verdict).
