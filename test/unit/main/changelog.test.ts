import { it } from 'vitest'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import path from 'node:path'
import * as typed1 from '../../../tools/build-changelog'

// loose data on purpose: the modules are called untyped
const { parseReleaseNotes, buildChangelog }: any = typed1

it('release notes and what is new', async () => {
  // README.md has the notes of the package.json version and src/shared/changelog.json follows it (same check as the release)
  execFileSync(process.execPath, [path.join(__dirname, '../../../tools/build-changelog.js'), '--check'], {
    stdio: 'pipe',
  })

  assert.deepEqual(
    parseReleaseNotes(
      '# Title\n- not a note\n### 2.0.0\n\n- **New**: a\n- b\n\n### 1.9.0\n- c\nEarlier notes:\n### 1.0.0\n- old',
    ),
    [
      { version: '2.0.0', notes: ['**New**: a', 'b'] },
      { version: '1.9.0', notes: ['c'] },
    ],
  )
  assert.deepEqual(
    buildChangelog({
      readme: '### 2.0.0\n- a\n### 1.9.0\n- b',
      version: '2.0.0',
      dates: { '1.9.0': '2026-01-01' },
      today: '2027-01-02',
    }),
    [
      { version: '2.0.0', date: '2027-01-02', notes: ['a'] },
      { version: '1.9.0', date: '2026-01-01', notes: ['b'] },
    ],
  )
  assert.throws(
    () => buildChangelog({ readme: '### 1.9.0\n- b', version: '2.0.0' }),
    /no release notes for 2\.0\.0/,
    'a release without its notes fails',
  )
  assert.throws(() => buildChangelog({ readme: '### 2.0.0\n\n### 1.9.0\n- b', version: '2.0.0' }), /no "- " bullet/)

})
