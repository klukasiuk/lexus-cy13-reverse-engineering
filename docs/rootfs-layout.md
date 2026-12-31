# Root filesystem layout and privilege surface

[Project overview](../README.md) · [Boot and init](boot-and-init.md) · [Accounts and authentication](accounts-and-auth.md) · [System processes](system-processes.md)

What the Operating System component unpacks to, and where the privilege surface is. Produced by `kwi_analyzer/rootfs_analyzer.py`, which walks the decoded OS TAR and writes `analysis/rootfs.json` (summary + privilege surface) and `analysis/rootfs_manifest.jsonl` (one line per entry: path, kind, mode, uid, gid, size, link). Permissions are from TAR metadata, so they reflect on-device mode/uid/gid. Evidence from the `CC00` (`LE.23.92`) build, whose OS component is GZIP-valid; the `CC83` OS fails its CRC (see [container format](firmware-format.md#operating-system-integrity-anomaly)) and unpacks only partially.

## What it is

A standard FHS Linux root filesystem — a **Fedora-derived userland on a BusyBox base**. `7013` entries total: `4635` files, `978` directories, `368` symlinks, `1024` hardlinks, `8` character device nodes, no block devices. BusyBox provides the core utilities (`103` applet symlinks point at it). The bulk of the tree is under `usr/` (`5057` entries) and `lib/` (`1023`).

| Top-level | Entries | | Top-level | Entries |
| --- | ---: | --- | --- | ---: |
| `usr` | 5057 | | `sbin` | 147 |
| `lib` | 1023 | | `bin` | 117 |
| `etc` | 543 | | `var` | 97 |
| `mnt` | 11 | | `home` | 7 |

## Privilege surface

The notable result is how **small** it is:

- **No setuid or setgid binaries** anywhere in the image (`setuid_count=0`, `setgid_count=0`). There is no classic SUID local-escalation surface. The practical reason is that an embedded unit like this runs its services as root already (see [accounts](accounts-and-auth.md)), so it ships none.
- **Everything is owned `root:root`** (`nonroot_owned_count=0`).
- **One world-writable path**: `tmp/.ICE-unix`, mode `1777` (sticky) — the standard ICE socket directory, benign.
- All of `home`, `media`, `mnt`, `root`, `srv`, `tmp`, `var` are **real directories** (not symlinks), so writable mount points for runtime state exist on the active rootfs — relevant to where added code or data could persist, *if* write access is obtained.

## Device nodes — the hardware interface surface

Eight static character device nodes are shipped under `lib/udev/devices/`. These are the vendor's direct hardware interfaces and are the most interesting part of the manifest:

| Node | Major:minor | Likely role (inferred) |
| --- | --- | --- |
| `flash` | 202:0 | direct flash access |
| `mem_dev` | 200:0 | memory device |
| `gpo_dev` | 201:0 | general-purpose output |
| `tsw_dev` | 210:0 | (vendor) |
| `esw_dev` | 211:0 | (vendor) |
| `pls_dev` | 212:0 | (vendor) |
| `vcl_dev` | 213:0 | (vendor) |
| `pme_dev` | 239:0 | (vendor) |

The major numbers (200+) are in the Linux local/experimental range, so each is backed by a vendor kernel driver (cross-reference [kernel drivers](kernel-drivers.md)). `flash` (direct flash access) and `mem_dev` stand out as the device nodes most worth understanding next.

## Takeaways

- The image is a full Fedora/BusyBox Linux, not a minimal purpose-built rootfs — a large, familiar userland to work with.
- The privilege surface inside the image is minimal (no SUID, all root-owned), which is a *consequence* of services running as root, not a hardening measure.
- The vendor hardware lives behind the eight `lib/udev/devices/*` character nodes; the driver backing each (especially `flash`) is the natural next target for understanding how the unit talks to its own hardware.

_Last updated 2026-12-31. Full per-entry manifest in `analysis/rootfs_manifest.jsonl`._
