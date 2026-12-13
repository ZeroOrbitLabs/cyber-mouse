# Server / bastion-side limits and logging

Cyber Mouse can be hardened on the Mac, but if the Mac is compromised the
attacker inherits whatever the saved keys can do. Bound that on the server:
a stolen key should give the least access, for the shortest time, and leave
evidence somewhere the Mac cannot erase. Nothing here is applied by the app;
these are templates for the server owner.

## 1. Restrict each key in `authorized_keys`

One key per machine and per purpose, restricted as far as the job allows:

```text
# interactive admin key, only from the home IP, no forwarding at all
from="203.0.113.10",restrict ssh-ed25519 AAAA... cyber-mouse-mac

# bastion/jump key: can only forward to one target, no shell
from="203.0.113.10",restrict,port-forwarding,permitopen="10.0.0.5:22" ssh-ed25519 AAAA... cyber-mouse-jump

# automation key: one forced command, nothing else
from="203.0.113.10",restrict,command="/usr/local/bin/deploy-status" ssh-ed25519 AAAA... cyber-mouse-ci
```

`restrict` disables agent/X11/port forwarding, PTY and user rc; add back only
what is needed (`pty`, `port-forwarding` + `permitopen`). Never enable agent
forwarding to a server you do not fully control. Prefer short-lived SSH
certificates (`sshd` `TrustedUserCAKeys`, `ssh-keygen -s ca -V -5m:+8h`) so a
stolen key expires by itself.

## 2. sshd limits (`/etc/ssh/sshd_config.d/99-hardening.conf`)

```text
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
AllowUsers deploy admin
MaxAuthTries 3
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
AllowAgentForwarding no
AllowTcpForwarding local
X11Forwarding no
LogLevel VERBOSE
```

`LogLevel VERBOSE` logs the key fingerprint of every login, which is what
makes a stolen key attributable. Add fail2ban (or `PerSourcePenalties` on
OpenSSH 9.8+) on the SSH port.

## 3. Logging the Mac cannot erase

- Ship `auth.log` / the journal off the server (rsyslog, journald remote,
  Vector, …) to a place with different credentials; alert on logins from a
  new IP, a new key fingerprint, or outside usual hours.
- Keep the local Cyber Mouse audit log (`audit.log` in the app data folder:
  backup export/import, host-key trust decisions) in your Mac backups; it
  shows what the app did, while the server log shows what the key did.
- Review `last`, `journalctl -u ssh`, and `authorized_keys` files monthly;
  remove keys of machines you no longer use.

## 4. Blast-radius checklist

- [ ] Separate key per machine; no key shared between Mac, CI and servers.
- [ ] Bastion key cannot get a shell; target keys cannot forward.
- [ ] Sudo is per-command (`sudoers` command list), not blanket `ALL`.
- [ ] Backups/snapshots of the server exist under different credentials.
- [ ] A revocation path is rehearsed: remove the key line, kill sessions
      (`pkill -u user sshd`), rotate anything the key could reach.
