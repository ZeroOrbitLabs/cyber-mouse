// Signed updates: SHA256SUMS.txt of a release is signed with the maintainer's
// Ed25519 key (tools/sign-release.js); the public key is embedded here. A
// compromised GitHub account alone cannot ship a manual update package the
// app will open: the signature and the file hash must both verify.
import crypto from 'node:crypto'

/** Ed25519 public key (SPKI DER, base64) for release SHA256SUMS signatures. */
export const UPDATE_SIGNING_PUBLIC_KEY = 'MCowBQYDK2VwAyEAvyiOSeeo80/oH4k1InR4A/fZ4n6xe9DSqF7a31riekQ='

/** Verify a base64 Ed25519 signature over the SHA256SUMS text. */
export function verifySumsSignature(sums: string, signatureBase64: string): boolean {
  try {
    const key = crypto.createPublicKey({
      key: Buffer.from(UPDATE_SIGNING_PUBLIC_KEY, 'base64'),
      format: 'der',
      type: 'spki',
    })
    return crypto.verify(null, Buffer.from(sums, 'utf8'), key, Buffer.from(signatureBase64.trim(), 'base64'))
  } catch {
    return false
  }
}

/** The sha256 listed for `name` in a SHA256SUMS text, or null. */
export function sumsDigest(sums: string, name: string): string | null {
  for (const line of sums.split('\n')) {
    const match = line.trim().match(/^([0-9a-f]{64})\s+\*?(.+)$/i)
    if (match?.[1] && match[2]?.trim() === name) return match[1].toLowerCase()
  }
  return null
}
