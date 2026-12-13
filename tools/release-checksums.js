#!/usr/bin/env node
// Generate (or verify) a SHA256SUMS.txt for Cyber Mouse release assets.
//
// Usage:
//   node tools/release-checksums.js [files...]        # write SHA256SUMS.txt
//   node tools/release-checksums.js --out dist/SHA256SUMS.txt dist/*.dmg dist/*.zip
//   node tools/release-checksums.js --verify [SHA256SUMS.txt]
//
// With no files it hashes the release artifacts in dist/ (*.dmg, *.zip,
// *.exe, *.AppImage, *.deb, *.rpm, *.tar.gz) and writes dist/SHA256SUMS.txt.
// The output format is the standard `sha256sum` format, so users can verify
// with `shasum -a 256 -c SHA256SUMS.txt` (macOS) or `sha256sum -c` (Linux).
'use strict'

const crypto = require('node:crypto')
const fs = require('node:fs')
const path = require('node:path')

const ARTIFACT_RE = /\.(dmg|zip|exe|AppImage|deb|rpm|tar\.gz)$/

function sha256File(file) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256')
    const stream = fs.createReadStream(file)
    stream.on('data', (chunk) => hash.update(chunk))
    stream.on('error', reject)
    stream.on('end', () => resolve(hash.digest('hex')))
  })
}

async function generate(files, out) {
  const lines = []
  for (const file of [...files].sort()) {
    const digest = await sha256File(file)
    // Basename only: the sums file sits next to the assets in the release.
    lines.push(`${digest}  ${path.basename(file)}`)
    console.log(lines[lines.length - 1])
  }
  fs.writeFileSync(out, lines.join('\n') + '\n')
  console.log(`Wrote ${out} (${lines.length} file(s))`)
}

async function verify(sumsFile) {
  const dir = path.dirname(path.resolve(sumsFile))
  const entries = fs
    .readFileSync(sumsFile, 'utf8')
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const match = line.match(/^([0-9a-f]{64})\s+\*?(.+)$/i)
      if (!match) throw new Error(`Bad line in ${sumsFile}: ${line}`)
      return { digest: match[1].toLowerCase(), name: match[2] }
    })
  let failed = 0
  for (const { digest, name } of entries) {
    const file = path.join(dir, name)
    if (!fs.existsSync(file)) {
      console.log(`${name}: MISSING`)
      failed++
      continue
    }
    const actual = await sha256File(file)
    const ok = actual === digest
    console.log(`${name}: ${ok ? 'OK' : 'FAILED'}`)
    if (!ok) failed++
  }
  if (failed) process.exitCode = 1
}

async function main() {
  const args = process.argv.slice(2)
  if (args[0] === '--verify') {
    await verify(args[1] || 'SHA256SUMS.txt')
    return
  }
  let out = null
  const files = []
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--out') out = args[++i]
    else files.push(args[i])
  }
  if (!files.length) {
    const dist = path.join(process.cwd(), 'dist')
    if (!fs.existsSync(dist)) {
      console.error('No files given and no dist/ directory. Pass asset files explicitly.')
      process.exitCode = 1
      return
    }
    for (const name of fs.readdirSync(dist)) {
      if (ARTIFACT_RE.test(name)) files.push(path.join(dist, name))
    }
    if (!files.length) {
      console.error('No release artifacts found in dist/.')
      process.exitCode = 1
      return
    }
    out = out || path.join(dist, 'SHA256SUMS.txt')
  }
  await generate(files, out || 'SHA256SUMS.txt')
}

main().catch((error) => {
  console.error(error.message)
  process.exitCode = 1
})
