# Boot and init flow

[Project overview](../README.md) · [Root filesystem](rootfs-layout.md) · [Accounts and authentication](accounts-and-auth.md) · [SSH and networking](ssh-and-networking.md) · [Startup sequence](startup-sequence.md)

How the unit comes up, and where (if anywhere) an interactive shell is reachable. Produced by `kwi_analyzer/initflow_analyzer.py`, which reads `/etc/inittab`, the Upstart jobs in `/etc/event.d/`, and the SysV `rc*.d` links from the decoded OS TAR, and writes `analysis/boot_init.json`. Evidence from the `CC00` build. This is a static reconstruction, not a runtime trace.

## Init system

**Upstart, with SysV-rc compatibility.** `/etc/inittab` carries only the default runlevel and states that initialization is driven by Upstart jobs under `/etc/event.d/`. The jobs present are: `rcS`, `rcS-sulogin`, `rc0`–`rc6`, `serial`, `tty1`–`tty6`, `console`, `prefdm`, `control-alt-delete`, `logd`, `plymouth-shutdown`, `quit-plymouth`.

**Default runlevel: 3** (`id:3:initdefault:`) — full multi-user, no X.

## Boot chain

1. U-Boot loads the kernel (`console=ttySC2,115200`, `mem=512M`; see the U-Boot environment in [SSH and networking](ssh-and-networking.md)).
2. Upstart `rcS` runs on `startup` and calls the legacy `/etc/rc`, driving the SysV scripts.
3. The system enters runlevel 3 and starts the rc3 services below.

**Services started at runlevel 3** (in order, from `rc3.d/S*`):

`syslog-ng` → `network` → `udev-post` → `ften13pf` → `crond` → `local`

- `network` comes up by default, and `crond` runs. `local` is the `rc.local` hook.
- **`ften13pf`** is the vendor platform service (the `ften`/`13pf` naming matches the unit's process set) — the head-unit application layer. Cross-reference [system processes](system-processes.md).

## Where a shell could appear

This is the part that matters for gaining access, and the answer is "only narrowly":

- **VGA/text gettys are disabled.** The `tty1`–`tty6` jobs have their `exec`/`respawn` lines commented out — expected for a headless unit with no attached keyboard/VGA.
- **The serial getty is conditional.** The `serial` job starts a getty only on the event `fedora.serial-console-available`, which a udev helper emits **only if the serial port is the primary console** (decided by the kernel command line / bootloader). So a serial login prompt depends on the boot configuration making `ttySC2` the primary console, not on anything in userspace.
- **Single-user mode requires the root password.** `rcS-sulogin` runs on `runlevel S` and invokes `sulogin`, so dropping to runlevel 1/S prompts for the root password rather than handing out a free root shell. (Whether that password is known is a separate question — see [accounts](accounts-and-auth.md).)

## sshd: present but never started — resolved

`sshd` has an init script (`/etc/rc.d/init.d/sshd`) but its `rc*.d` links are **`K`-kill in every runlevel 0–6, with no `S`-start link anywhere**:

```
sshd  init_script=True  start_links=[]  kill_links=[rc0.d..rc6.d]
```

So the daemon is explicitly disabled at every runlevel — it is not merely omitted, it is actively stopped. This resolves the open "sshd present, not started" question from [SSH and networking](ssh-and-networking.md): enabling it would require adding a start link (or starting it by hand), which needs a write/root foothold first.

## Takeaways

- Boot is Upstart → SysV rc → runlevel 3; the head-unit stack starts via `ften13pf`.
- The only interactive-shell surface is the **serial console**, and only when the boot configuration makes `ttySC2` the primary console; single-user is gated by `sulogin`.
- `sshd` is deliberately disabled in all runlevels, so remote login is not available without first changing that on the device.

_Last updated 2026-12-31. Job and service detail in `analysis/boot_init.json`._
