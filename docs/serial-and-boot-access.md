# Serial console and boot paths (access surface)

[Project overview](../README.md) · [Boot and init](boot-and-init.md) · [Accounts and authentication](accounts-and-auth.md) · [SSH and networking](ssh-and-networking.md)

How the bootloader brings the system up, which serial port is the primary console, and where an interactive shell could be reached. Produced by `kwi_analyzer/bootpath_analyzer.py`, which interprets the U-Boot default environment that `boot_analyzer` extracts from the Boot component and writes `analysis/boot_paths.json`, resolving `${var}` references so the command lines are shown expanded. This is the **default environment in the image**; the on-device environment, straps or fuses could differ. Candidate, not a runtime trace. Evidence from the `CC00` build (the environment is identical across versions).

## The serial console is the primary console

The environment sets two consoles:

```
con = console=ttyUSB0,115200 console=ttySC2,115200
```

Linux uses the **last** `console=` on the command line as `/dev/console`, so **`ttySC2` at 115200 is the primary console**. That matters because the Upstart `serial` job starts a login getty only for the primary serial console (see [boot and init](boot-and-init.md)) — so on this configuration a **login prompt appears on `ttySC2`**. Physical access to that UART at 115200 8N1 therefore yields a console login (which then needs the root password — see [accounts](accounts-and-auth.md)).

## Default boot

`bootcmd = run sd_boot` → the SD path (`sd_boot` → `sd_lboot` → `sl_set`), which builds:

```
noinitrd no_console_suspend quiet console=ttyUSB0,115200 console=ttySC2,115200
  init=/sbin/init root=${root_dev} rootfstype=ext3 ro rootwait
```

So the unit loads the kernel `uImage_T_LDA_EU_1M` (to `0x44007FC0`), mounts an **ext3 root from SD**, and runs **`/sbin/init` (Upstart)** into runlevel 3 — the normal path. A failed SD boot falls through to `rescue_boot` → `initrd_boot`, a RAM-disk rescue (`root=/dev/ram`, console `ttySC2`).

**`bootdelay = 0`** — U-Boot auto-boots with no countdown, so there is no obvious window to interrupt into the U-Boot prompt. Every boot macro begins with a vendor `boot_sh` command, and there is an `auto_boot_sh` variable; together these are a **candidate** conditional entry into the U-Boot shell, but the trigger (a key, strap or GPIO) is unknown and not resolvable from the image.

## Alternative boot modes

The environment defines developer/factory modes, each selected by running an env macro that appends a runlevel to the kernel command line:

| Mode | Effect | Shell/access relevance |
| --- | --- | --- |
| `single_user` | `init1` appends runlevel **`1`** → `sd_boot` | Single-user → `sulogin` → **root password required** |
| `network` | `init2` appends runlevel **`2`** + `ip=` | Multi-user with networking |
| `nfs_apl` | `init4` appends runlevel **`4`** + `opt_nfs_target=10.0.2.2:/usr/local/export/opt/` | Factory/dev mode mounting an NFS `opt` share |
| `nt_boot` | TFTP load + NFS root (`root=/dev/nfs nfsroot=10.0.2.2:/usr/local/export`) | Full network/dev boot |

The network identities `ipaddr=10.0.2.15` / `serverip=10.0.2.2` are the **QEMU user-mode networking defaults**, so the NFS/TFTP developer workflow was built around an emulator and would need the host and addresses reconfigured to use on real hardware.

## Access synthesis

Putting this together with [accounts and authentication](accounts-and-auth.md):

1. **Serial console on `ttySC2` (115200)** is the primary console and presents a login prompt — the realistic first foothold, gated on the **root password** (the MD5-crypt hash, not yet recovered).
2. **Single-user** is also password-gated (`sulogin`), so it is not a free root shell.
3. **The strongest path is the U-Boot prompt.** If it can be reached (via `boot_sh` / a strap — unknown), the kernel command line can be set to `init=/bin/sh` for a **passwordless root shell**, or pointed at an attacker-controlled NFS/TFTP/RAM-disk root. But `bootdelay=0` means there is no guaranteed interrupt window, so whether the prompt is reachable is the key open question.
4. All of the above require **physical access to the serial lines** (board teardown and a UART adapter at 115200).

## Next steps

- **Hardware:** locate the `ttySC2` UART test points on the board (teardown) and check whether the U-Boot prompt is reachable (key/strap at power-on). If it is, `init=/bin/sh` gives root without the password; if not, the fallback is recovering the root password for the serial login.
- **Firmware:** identify what the vendor `boot_sh` command does (it lives in the `SH Base` / `Boot` components), since it gates U-Boot-shell entry.

_Last updated 2026-12-31. Full resolved environment and boot modes in `analysis/boot_paths.json`._
