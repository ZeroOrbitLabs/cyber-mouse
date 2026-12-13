# Security policy

Cyberdog holds SSH credentials and opens sessions on production servers, so security reports are handled first.

## Supported versions

Only the latest release gets security fixes. The app offers updates on its own; please check that you are on the
[latest release](https://github.com/c6w67s9zjr-star/cyber-mouse/releases/latest) before reporting.

## Reporting a vulnerability

Please do not open a public issue for a vulnerability. Report it privately through GitHub instead:
[**Report a vulnerability**](https://github.com/pickywawa/cyberdog/security/advisories/new).

Include what you can of:

- the version and operating system,
- what an attacker can do and under which conditions (malicious server, local access, crafted import file…),
- steps or a proof of concept to reproduce it.

You will get an answer within a week. Once the issue is confirmed, the fix ships in a new release, credited to you
unless you prefer otherwise, and the advisory is published after the release is out.

## Scope

In scope: the desktop app (main process, interface, preload bridge), the way it stores credentials, verifies host
keys and runs commands on servers, the import of other clients' configurations, the update mechanism and the release
artifacts.

Out of scope: vulnerabilities in the servers you connect to, and issues that need an attacker who already controls
your user account on this computer.

## Verifying a release

Cyber Mouse releases are built by GitHub Actions from a tag and published on
[GitHub Releases](https://github.com/c6w67s9zjr-star/cyber-mouse/releases).
This fork has no Apple Developer ID, so its macOS builds are **unsigned**
(ad-hoc only) and **not notarized** — unlike upstream Cyberdog. Every
release from v2.4.0 on ships a `SHA256SUMS.txt` of its files; verify before
first launch (full notes in [docs/release-verification.md](docs/release-verification.md)):

```sh
shasum -a 256 -c SHA256SUMS.txt --ignore-missing   # macOS
sha256sum -c SHA256SUMS.txt --ignore-missing       # Linux
```
