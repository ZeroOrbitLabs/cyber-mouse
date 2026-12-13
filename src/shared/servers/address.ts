// A saved SSH address whose host and login were swapped (host "admin", user "100.64.0.2") can never connect:
// the login is an IP address and the host is a plain login name. Detect that unambiguous case and swap back.
// Also accept "user@host" typed into the host field.
const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/
const IPV6 = /^\[?[0-9a-f]*:[0-9a-f:]+\]?$/i

export const isIpAddress = (value: string): boolean => IPV4.test(value) || IPV6.test(value)

export function fixSwappedAddress(host: string, user: string | undefined): { host: string; user: string | undefined } {
  const h = (host ?? '').trim()
  const u = user?.trim()
  const at = h.lastIndexOf('@')
  if (at > 0 && at < h.length - 1) {
    // "user@host" in the host field: the part after @ is the real host.
    return { host: h.slice(at + 1), user: u && !isIpAddress(u) ? u : h.slice(0, at) }
  }
  if (u && isIpAddress(u) && h && !isIpAddress(h) && !h.includes('.')) {
    return { host: u.replace(/^\[|\]$/g, ''), user: h }
  }
  return { host: h, user: u }
}
