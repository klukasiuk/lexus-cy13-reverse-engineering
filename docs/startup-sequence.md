# Static startup evidence

Snapshot for `13LHDAEU-CC83_9999.kwi` (version `LE.40.41`). The [startup analyzer](../kwi_analyzer/startup_analyzer.py) writes a fresh copy to `analysis/startup_sequence.md` for each run. Companion JSON reports stay in the same output folder.

These are archive observations. Execution order and active mounts remain unverified.
Script scans use the first 64 KiB only.

Some startup evidence comes from an archive that failed integrity checks.
- inittab selects runlevel 3.
- Init binary strings include upstart.

## Candidate default boot path

- The startup event selects the rcS job.
- rcS references rc.sysinit.
- rcS reads initdefault and references telinit. The configured level is 3.
- The rc3 job references the SysV runner.
- 01 `syslog-ng`
- 15 `network`
- 26 `udev-post`
- 30 `ften13pf`
  - Script references `./PROC_SYSTEM`.
- 90 `crond`
- 99 `local`

## Event jobs

- `/etc/event.d/console` starts on `stopped rc2, stopped rc3, stopped rc4, started prefdm`.
- `/etc/event.d/control-alt-delete` starts on `control-alt-delete`.
- `/etc/event.d/plymouth-shutdown` starts on `stopped prefdm`.
- `/etc/event.d/prefdm` starts on `stopped rc5`.
- `/etc/event.d/quit-plymouth` starts on `runlevel S, stopping rc2, stopping rc3, stopping rc4`.
- `/etc/event.d/rc0` starts on `runlevel 0`.
  Command references include `/etc/rc.d/rc`.
- `/etc/event.d/rc1` starts on `runlevel 1`.
  Command references include `/etc/rc.d/rc, telinit`.
- `/etc/event.d/rc2` starts on `runlevel 2`.
  Command references include `/etc/rc.d/rc`.
- `/etc/event.d/rc3` starts on `runlevel 3`.
  Command references include `/etc/rc.d/rc`.
- `/etc/event.d/rc4` starts on `runlevel 4`.
  Command references include `/etc/rc.d/rc`.
- `/etc/event.d/rc5` starts on `runlevel 5`.
  Command references include `/etc/rc.d/rc`.
- `/etc/event.d/rc6` starts on `runlevel 6`.
  Command references include `/etc/rc.d/rc`.
- `/etc/event.d/rcS` starts on `startup`.
  Command references include `/etc/rc.d/rc.sysinit, telinit`.
- `/etc/event.d/rcS-sulogin` starts on `runlevel S`.
  Command references include `telinit`.
- `/etc/event.d/serial` starts on `fedora.serial-console-available *`.
- `/etc/event.d/tty1` starts on `stopped rc2, stopped rc3, stopped rc4`.
- `/etc/event.d/tty2` starts on `stopped rc2, stopped rc3, stopped rc4, started prefdm`.
- `/etc/event.d/tty3` starts on `stopped rc2, stopped rc3, stopped rc4, started prefdm`.
- `/etc/event.d/tty4` starts on `stopped rc2, stopped rc3, stopped rc4, started prefdm`.
- `/etc/event.d/tty5` starts on `stopped rc2, stopped rc3, stopped rc4, started prefdm`.
- `/etc/event.d/tty6` starts on `stopped rc2, stopped rc3, stopped rc4, started prefdm`.

## SysV links

Priority shows configured ordering within each action. It does not prove dependencies.

- Runlevel 0 stop 25 `sshd`
- Runlevel 0 stop 60 `crond`
- Runlevel 0 stop 75 `udev-post`
- Runlevel 0 start 00 `killall`
- Runlevel 0 start 01 `halt`
- Runlevel 1 stop 25 `sshd`
- Runlevel 1 stop 60 `crond`
- Runlevel 1 start 26 `udev-post`
- Runlevel 2 stop 25 `sshd`
- Runlevel 2 start 26 `udev-post`
- Runlevel 2 start 90 `crond`
- Runlevel 2 start 99 `local`
- Runlevel 3 stop 25 `sshd`
- Runlevel 3 start 01 `syslog-ng`
- Runlevel 3 start 15 `network`
- Runlevel 3 start 26 `udev-post`
- Runlevel 3 start 30 `ften13pf`
- Runlevel 3 start 90 `crond`
- Runlevel 3 start 99 `local`
- Runlevel 4 stop 25 `sshd`
- Runlevel 4 start 26 `udev-post`
- Runlevel 4 start 90 `crond`
- Runlevel 4 start 99 `local`
- Runlevel 5 stop 25 `sshd`
- Runlevel 5 start 26 `udev-post`
- Runlevel 5 start 90 `crond`
- Runlevel 5 start 99 `local`
- Runlevel 6 stop 25 `sshd`
- Runlevel 6 stop 60 `crond`
- Runlevel 6 stop 75 `udev-post`
- Runlevel 6 start 00 `killall`
- Runlevel 6 start 01 `reboot`

## Application command references

- `/etc/rc.d/init.d/ften13pf` line 104 references `./PROC_SYSTEM`. Matching ELF component: Audio.
- `/etc/rc.d/init.d/ften13pf` line 109 references `./PROC_SYSTEM`. Matching ELF component: Audio.

A script reference cannot establish which process launches the UI.
Found 8 static mount entries. See `filesystem_mounts.json`.
