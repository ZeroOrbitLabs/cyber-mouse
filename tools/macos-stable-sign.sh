#!/bin/bash
# Cyber Mouse: make macOS Keychain "Always Allow" stick.
#
# Why: release builds are ad-hoc signed (no Apple Developer ID). An ad-hoc
# signature identifies the app by its binary hash, and recent macOS does not
# persist "Always Allow" for such apps, so the Keychain password prompt comes
# back. Re-signing the installed app once with a stable self-signed
# code-signing certificate (created here, kept in your login keychain) makes
# the grant persist. Re-run this after installing a new Cyber Mouse version
# until CI signs releases with the stable identity.
#
# Usage: bash macos-stable-sign.sh ["/Applications/Cyber Mouse.app"]
set -euo pipefail

APP="${1:-/Applications/Cyber Mouse.app}"
CERT_CN="Cyber Mouse Local Signing"

if [ ! -d "$APP" ]; then
  echo "Not found: $APP" >&2
  echo "Install Cyber Mouse in /Applications first, or pass its path." >&2
  exit 1
fi

# Note: no -v flag: a self-signed identity is reported as not trusted and
# would be hidden by -v, but codesign can still use it.
if security find-identity -p codesigning 2>/dev/null | grep -qF "$CERT_CN"; then
  echo "Reusing existing identity: $CERT_CN"
else
  echo "Creating self-signed code-signing identity: $CERT_CN"
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  cat > "$TMP/cert.cnf" <<EOF
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = $CERT_CN
[ext]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,codeSigning
EOF
  openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 3650 \
    -keyout "$TMP/key.pem" -out "$TMP/cert.pem" -config "$TMP/cert.cnf" >/dev/null 2>&1
  # macOS security import needs a non-empty password; this one only protects
  # the temporary .p12 in transit to the keychain and is not a secret.
  openssl pkcs12 -export -inkey "$TMP/key.pem" -in "$TMP/cert.pem" \
    -out "$TMP/identity.p12" -passout pass:cyber-mouse-local >/dev/null 2>&1
  security import "$TMP/identity.p12" -P cyber-mouse-local -T /usr/bin/codesign >/dev/null
fi

echo "Signing $APP"
codesign --force --deep --timestamp=none --sign "$CERT_CN" "$APP"
xattr -dr com.apple.quarantine "$APP" 2>/dev/null || true
codesign --verify --deep --strict "$APP"
echo "Designated requirement:"
codesign -d -r- "$APP" 2>&1 | grep 'designated =>' || true
echo
echo "Done. Launch Cyber Mouse and click \"Always Allow\" once;"
echo "the Keychain prompt should not come back for this build."
