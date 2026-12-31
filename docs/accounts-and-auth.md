# Accounts and authentication posture

[Project overview](../README.md) · [Boot and init](boot-and-init.md) · [Root filesystem](rootfs-layout.md) · [SSH and networking](ssh-and-networking.md)

Who can log in, by what means, and how authentication is configured. Produced by `kwi_analyzer/credentials_analyzer.py`, which reads `/etc/passwd`, `/etc/shadow`, `/etc/ssh/sshd_config`, the PAM stacks and any key material from the decoded OS TAR, and writes `analysis/accounts_auth.json`. Evidence from the `CC00` build. Raw crypt strings are recorded in the JSON for offline testing of the owner's own firmware; a present hash is not a known password, only a crackable one.

## Accounts

The only UID-0 account is **`root`** (shell `/bin/sh`). The remaining `/etc/passwd` entries are the standard Fedora system accounts. Four entries carry a real login shell — `root`, `cyrus`, `httpd`, `pop` — but of these only `root` has a usable password (the others are locked in `/etc/shadow`, below).

## Password status (`/etc/shadow`)

| Account | Status |
| --- | --- |
| `root` | **`md5crypt` hash — not locked, not empty**: `$1$4T7CKVi5$ugZIk3.X8J2OXCCVq163O1` |
| all others | `*` locked (no password) |

The headline: **root has an MD5-crypt (`$1$`) password set.** It is the only account with a settable hash, nothing uses an empty password, and the hash is MD5-crypt — weak by modern standards and **crackable offline** (e.g. with `john`/`hashcat` against the string above). This is the single most useful fact for the access question: a recovered root password works anywhere root login is reachable (serial console, single-user `sulogin`, or sshd if it were enabled).

## SSH configuration (`/etc/ssh/sshd_config`)

| Directive | Value |
| --- | --- |
| `PasswordAuthentication` | `yes` |
| `PermitEmptyPasswords` | `yes` |
| `PermitRootLogin` | `yes` (OpenSSH 5.x default; not set in file) |
| `PubkeyAuthentication` | `yes` (default) |
| `ChallengeResponseAuthentication` | `no` |
| `UsePAM` | `yes` |

If `sshd` were running, it would accept **root password login** (and even empty passwords). But `sshd` is disabled in every runlevel — see [boot and init](boot-and-init.md) — so this posture only takes effect after the daemon is started on the device.

Two supporting findings:

- **PAM allows empty passwords.** `nullok` appears in `system-auth` and `password-auth`, so the PAM stack would accept an empty password where one is set.
- **Private SSH host keys are shipped in the image**: `ssh_host_rsa_key`, `ssh_host_dsa_key`, `ssh_host_key`. These are baked into the firmware rather than generated per unit, so every unit on this build shares them (an impersonation/MITM consideration, minor on its own).

## Other services

`vsftpd` is present and its config has `anonymous_enable=YES`, but it is **not** in the runlevel-3 start set, so it does not run by default. Worth noting as a configured-but-dormant network service.

## Access synthesis

Tying this to [boot and init](boot-and-init.md), there are two local routes to a root shell, both gated:

1. **Serial console** — if the boot configuration makes `ttySC2` the primary console, a getty appears; logging in (or passing `sulogin` in single-user) needs the **root password**, i.e. cracking the MD5 hash above. Needs physical access to the serial lines.
2. **Enable sshd, then password-login as root** — the config already permits it, but adding the start link (or launching the daemon) needs a prior write/root foothold, so this is a post-foothold convenience, not an initial way in.

Neither is a remote, unauthenticated path as the image ships. The MD5 root hash is the highest-value lead; a serial console is the most likely first foothold. This is also the binding blocker for the native-payload route in [CarPlay feasibility](carplay-feasibility.md).

_Last updated 2026-12-31. Full account, shadow, sshd and PAM detail in `analysis/accounts_auth.json`._
