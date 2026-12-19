# Secret vaults — removed

Secret vault integrations were removed in Cyber Mouse 2.5.15. There is no
1Password, Bitwarden, HashiCorp Vault, AWS Secrets Manager, Azure Key Vault or
other vault connector in current Cyber Mouse, and no setting to add one.

Passwords and SSH key passphrases are stored locally, encrypted with the
macOS Keychain. Remembered key passphrases are stored permanently and survive
quitting the app, macOS log out, Mac restart and app updates; only the
explicit Forget action deletes them.

This file replaces the former setup guide so old links land on the current
state instead of instructions for a removed feature.
