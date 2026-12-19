# Cyber Mouse: instructions for AI agents

## Releasing a version on GitHub

When asked to release or publish a version, every release ships its release notes: they are published with the GitHub release (there is no in-app updater or What's new tab).

1. Choose the version (semver: fixes only → patch, new features → minor) unless one is given.
2. Write the release notes **in English only**, at the top of the `## Release notes` section of `README.md`:
   a `### x.y.z` heading followed by `- ` bullets, one line each. Cover every user-visible change since the previous
   tag (`git log vPREVIOUS..HEAD`): what changed for the user and why it matters, not how it was coded. Feature names
   in **bold**, fixes as `Fixed: …`, issues as `[#n](https://github.com/ZeroOrbitLabs/cyber-mouse/issues/n)`. Keep `README.fr.md`, `site/` and `docs/` free of claims for removed features (account/teams, secret vaults, updater, Transfers panel, quick actions, built-in editor, bastions, Behavior/Options, import/export configuration, cloud storage backends).
3. `npm version x.y.z --no-git-tag-version`: its `version` script (`tools/build-changelog.js`) regenerates
   `src/shared/changelog.json` and stops with an error when the notes of x.y.z are missing.
4. `npm test` (it includes `node tools/build-changelog.js --check`).
5. Commit `release: x.y.z` with `package.json`, `package-lock.json`, `README.md` and `src/shared/changelog.json`, then
   `git tag -a vx.y.z -m "Cyber Mouse x.y.z"` and push. The build workflow is `.github/workflows/main.yml`; releases are **macOS universal only**, signed with the stable self-signed `Cyber Mouse Signing` identity (not Apple Developer ID, not notarized), with `SHA256SUMS.txt`.
6. Never upload to the Mac App Store unless explicitly asked; there is no Mac App Store edition.

## Running the app from the sources without touching the user's data

The main process (`src/main/index.ts`, bundled by electron-vite into `out/main/index.js`) forces `userData` to
`<appData>/Cyberdog` (`initializeUserData`), so setting `userData` alone still writes the real profile. Set
`app.setPath('appData', <temporary folder>)` before requiring `out/main/index.js` (see `test/e2e/launcher.cjs`), and
check `app.getPath('userData')` before the app is ready.

## Project layout and checks

- `src/main/` main process: `index.ts` the lifecycle, `app.ts` assembles the services (`core/`: settings,
  configuration, connections, SSH, window) and registers each feature (`features/<feature>/ipc.ts`, one folder per
  feature, receiving the `AppContext`). IPC handlers use `handle()` / `listen()` of `core/ipc.ts`, typed by
  `src/shared/ipc/contract.ts`: a new channel goes in the contract, `channels.ts` and its feature.
- `src/renderer/` the interface: Vue 3 (`<script setup>`), Pinia and TypeScript, one folder per feature in
  `src/renderer/src/features/<feature>/` registered by its `index.ts` (tabs, server views, settings pages, sidebar
  tools, hooks of the server list); `ui/` the shared components and dialogs, `layout/` the window.
- Styles: each feature keeps its stylesheet next to its components (`features/<feature>/<feature>.css`, `ui/…`,
  `layout/…`); the shared ones (theme, base, panel controls) are in `src/renderer/src/styles/`, and
  `styles/index.css` imports them all in cascade order (shared first). A new stylesheet is added there.
- `src/preload/` the `window.api` bridge, `src/shared/` pure logic used by both sides.
- `npm run dev` starts the app with electron-vite; `npm run build` bundles it into `out/`.
- `npm run check` runs Prettier, ESLint, the type checks and the unit tests; `npm run test:e2e` builds the app and
  runs the Playwright scenarios of `test/e2e/` against a local OpenSSH server; `npm run test:integration` runs the
  labs of `test/integration/` (real `sshd` daemons, a local TLS sandbox).
- Everything is TypeScript, tests included: Vitest files in `test/unit/{main,renderer,shared}`, one named case per
  behaviour (`describe` for a scenario whose cases follow each other). The main-process specs may use `any` for
  loose data; `test/unit/main/ipc-harness.ts` drives the IPC handlers against stub commands and
  `storage-harness.ts` the storage facades against fake servers.
- A Mac App Store stub (`build/mas/stubs`) is loaded in place of the module it replaces: it exports the same names,
  and its relative imports resolve from the replaced module's folder.
