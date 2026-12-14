// Cyber Mouse device-owner authentication helper (macOS).
//
// A tiny bundled process that asks LocalAuthentication for
// .deviceOwnerAuthentication — Touch ID when available, with the macOS
// account password as the system fallback — and reports the result as an
// exit code. It exists because neither Electron's promptTouchID (whose
// promise can stay unsettled after the owner confirms) nor an
// `osascript … with administrator privileges` dialog (a scary
// "script wants to modify your data" password-only prompt) is an
// acceptable unlock path.
//
// Usage: auth-helper --reason "Unlock Cyber Mouse"
// Exit:  0 authenticated
//        1 authentication failed / cancelled
//        2 device-owner authentication unavailable on this Mac
//        3 usage error
// The parent process enforces the hard timeout and kills this helper, so
// a stuck prompt can never hang the app.
import Foundation
import LocalAuthentication

var reason = "Unlock Cyber Mouse"
var args = Array(CommandLine.arguments.dropFirst())
while let arg = args.first {
    args.removeFirst()
    if arg == "--reason", let value = args.first {
        reason = value
        args.removeFirst()
    } else {
        FileHandle.standardError.write(Data("usage: auth-helper [--reason <text>]\n".utf8))
        exit(3)
    }
}

let context = LAContext()
context.localizedFallbackTitle = "Use Password"

var policyError: NSError?
guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &policyError) else {
    // No Touch ID and no account password (or authentication is disabled):
    // the parent decides how to treat "unavailable" — it must not lock the
    // owner out of their own app.
    exit(2)
}

let semaphore = DispatchSemaphore(value: 0)
var authenticated = false
context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, _ in
    authenticated = success
    semaphore.signal()
}
// The reply arrives on an internal queue; the parent's timeout is the
// bound, this wait only needs to not busy-spin.
_ = semaphore.wait(timeout: .now() + 300)
exit(authenticated ? 0 : 1)
