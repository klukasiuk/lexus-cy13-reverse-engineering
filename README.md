# Lexus CY13 Reverse Engineering

Reverse engineering the 2013 Lexus Display Audio firmware. The goal is to understand the KWI format, then assess CarPlay feasibility.

**Status**

Two versions of the 2013 `13LHDAEU` Display Audio firmware are analyzed in depth — `CC83` (`LE.40.41`) and `CC00` (`LE.23.92`). Both are parsed end to end by the analyzer, and comparing them resolved the remaining header unknowns (see [the container format](docs/firmware-format.md)). `CC00` also decodes with a GZIP-valid Operating System, so it is the reference build for the root-filesystem analysis below, where `CC83` only unpacks partially. Beyond the container, the on-disk Linux system has now been mapped: [root filesystem](docs/rootfs-layout.md), [boot and init](docs/boot-and-init.md), and [accounts and authentication](docs/accounts-and-auth.md). No hardware access or working CarPlay receiver yet.

**A note on "KWI"**

KWI is not a single standardized format. It is a family of vendor update containers whose layout varies considerably from one model, region and model-year to the next — in practice almost every KWI we have examined is built differently, and the year prefix does not predict which container a file uses. This project targets one specific container, the 2013 `LHDAEU`; other Toyota/Lexus firmware uses unrelated containers (the `RPRO` family and `VD12105C`) and is out of scope, noted only for context in [KWI container families](docs/kwi-versions.md). The analyzer therefore validates a strict `LHDAEU` profile and declines anything that does not match, rather than assuming a shared structure.

## Analyzer output

Place your `.kwi` files in `kwi_source/`. Run from the project root with Python 3.10 or later.

```sh
python kwi_analyzer/kwi_analyzer.py
```

The analyzer leaves the firmware unchanged and creates a new folder for each run.

```text
kwi_output/<firmware>_<timestamp>/
|-- extracted/                 Component binaries and decoded archives
\-- analysis/
    |-- mui/                   Screen metadata and candidate bitmap layouts
    |-- mra/                   GUI resources and MUI references
    |-- elf/                   ELF metadata, dependencies and process references
    |-- startup_sequence.md
    |-- startup_scripts.json
    |-- service_dependencies.json
    |-- filesystem_mounts.json
    |-- boot_environment.json  U-Boot environment variables
    |-- rootfs.json            OS filesystem summary and privilege surface
    |-- rootfs_manifest.jsonl  Full per-entry rootfs manifest
    |-- boot_init.json         Init system, runlevels, gettys, sshd status
    |-- accounts_auth.json     Accounts, shadow status, sshd/PAM posture
    |-- reprogramming.json     Updater (PROC_REPRO) indicators
    |-- bootsig.json           BootSig [length][MD5] manifest
    |-- carplay.json           Apple-integration / USB-role inventory
    |-- hmi_plugin.json        HMI dynamic-load / plugin-hook inventory
    |-- report.json
    |-- summary.txt
    |-- header_map.txt
    |-- component_prefixes.json
    \-- inventories/           Per-component JSON Lines files
```

Start with `analysis/summary.txt`. Paths in `report.json` are relative to `analysis/`.

## Verifying a file

For a quick integrity check without the full analysis, run:

```sh
python kwi_analyzer/kwi_verify.py
```

It prints PASS or FAIL for the container layout, each component's GZIP CRC32 and ISIZE, and the kernel uImage CRCs, and exits non-zero if any check fails. This checks internal consistency only, not authenticity: it does not verify the RSA-PSS signature the device updater checks, so a pass does not mean an image is genuine. The Operating System component is expected to FAIL here; see the [integrity anomaly](docs/firmware-format.md#operating-system-integrity-anomaly).

## Firmware under investigation

| Field | Observation |
| --- | --- |
| Firmware filename | `13LHDAEU-CC83_9999.kwi` |
| Internal model ID | `13LHDAEU-CC03` |
| Firmware version | `LE.40.41` |
| KWI size | 168,670,334 bytes |
| KWI SHA-256 | `caf7d01ae7d08266b18446a20cb0307abf0dacbeda7097df3bbe147fffe827aa` |
| Kernel | Linux 2.6.35.7 |
| Kernel image timestamp | 2016-05-30 22:32:31 UTC |
| CPU ABI | ARMv7, 32-bit EABI |
| Likely SoC | Renesas R8A7740 (R-Mobile A1) |
| Likely GPU | PowerVR SGX540 |

A second version, `13LHDAEU-CC00` (`LE.23.92`), is also analyzed. The two share this container exactly and differ only in per-version values; comparing them confirmed the header fields, and `CC00`'s valid OS component makes it the reference for the filesystem work.

The hardware identification comes from driver metadata. It still needs physical verification.

## KWI container

The [component table](docs/firmware-format.md) is a fixed run of twelve descriptors; the analyzer derives the table and payload offsets per version from the marker and model-ID length, so both `CC83` and `CC00` parse from the same profile. All 12 component ranges match in both samples.

| Component | Stored bytes | Observation |
| --- | ---: | --- |
| SH Base | 903,056 | Binary component |
| Middleware | 971,076 | 19 path records followed by GZIP/TAR |
| Operating System | 38,462,427 | GZIP integrity mismatch (CC83); valid on CC00 |
| Kernel | 1,829,692 | GZIP/TAR, U-Boot uImage |
| Device Driver | 15,307,040 | GZIP/TAR |
| Navigation | 157 | GZIP/TAR containing directories only |
| Bluetooth | 623,150 | GZIP/TAR |
| Audio | 20,983,860 | GZIP/TAR with applications and libraries |
| GUI | 17,694,740 | GZIP/TAR |
| Voice Recognition | 71,508,187 | GZIP/TAR |
| Boot | 381,000 | Binary component |
| BootSig | 88 | `[length][MD5]` integrity manifest (not an RSA signature) |

Both kernel CRCs match. Eight of nine GZIP streams pass validation.

**The OS component fails CRC and size checks on `CC83`.** It decodes to 32 bytes more than declared, localized to two alignment shifts (+22 and +10 bytes) at `cacerts` and `JOHAB.gz`. The cause is unknown but **build-specific** — the `CC00` version's OS is GZIP-valid. Treat recovered `CC83` OS files as unverified.

## Operating system

The Operating System component unpacks to a standard FHS Linux root filesystem — a **Fedora-derived userland on a BusyBox base** (7,013 entries; see [root filesystem layout](docs/rootfs-layout.md)). Notable points:

- **Privilege surface is minimal**: no setuid or setgid binaries anywhere, everything owned `root:root`, one benign world-writable directory.
- **Vendor hardware** sits behind eight static character device nodes under `lib/udev/devices/` — including `flash` (direct flash) and `mem_dev`, each backed by a vendor kernel driver (see [kernel drivers](docs/kernel-drivers.md)).
- Writable state directories (`tmp`, `var`, `home`, `media`, `mnt`) are real directories on the active rootfs.

### Boot and init

Init is **Upstart with SysV-rc compatibility**, default **runlevel 3**; the head-unit stack starts via the vendor `ften13pf` service (see [boot and init](docs/boot-and-init.md)). The only interactive-shell surface is the **serial console** on `ttySC2`, and only when the boot configuration makes it the primary console; the VGA gettys are disabled and single-user mode is gated by `sulogin`.

### Graphics and media

- `PROC_HMI` links to EGL, OpenGL ES 1.x and OpenVG.
- The firmware includes UIEvolution's UIEngine. Its role in the main UI is unclear.
- 266 of 267 MUI screen files suggest an 800 x 480 display.
- 59 [MRA archives](docs/gui-resources.md) contain 4,944 PNGs, 734 MCA, 25 MCM and 20 MCT files.
- `PROC_MMP` uses GStreamer 0.10 and a proprietary display sink; OpenMAX lists a Renesas H.264 decoder, and the sink accepts NV12 video. `PROC_AUDIO` and `PROC_MMP` use ALSA.

See the [startup sequence](docs/startup-sequence.md), [system processes](docs/system-processes.md) and [shared libraries](docs/shared-libraries.md). Playback latency, display ownership and audio routing still need hardware tests.

## Accounts, access and networking

- The only UID-0 account is `root`, and it carries a **settable MD5-crypt (`$1$`) password hash** — the only non-locked account, and weak enough to be crackable offline. Every other account is locked. See [accounts and authentication](docs/accounts-and-auth.md).
- `sshd` (OpenSSH 5.4p1) is present but has **stop links in all seven runlevels and no start link** — it is deliberately disabled, not merely omitted.
- If `sshd` were started its config would allow root password login (and even empty passwords); PAM carries `nullok`; private SSH host keys are baked into the image (shared across units); a `vsftpd` with anonymous access is configured but dormant.
- DHCP is configured for `usb0`, `usb1` and `wlan0` with automatic startup disabled; USB Ethernet drivers are present (port support unverified).

As the image ships there is no remote, unauthenticated way in. The realistic first foothold is the serial console, and the root MD5 hash is the highest-value lead. See [SSH and networking](docs/ssh-and-networking.md) and [kernel drivers](docs/kernel-drivers.md).

## Firmware update

The resident updater is `PROC_REPRO`. It locates a `.kwi` image on CD, SD or eMMC, parses a per-module offset/size table, checks a checksum and an RSA-PSS signature (in `libsecurity.so`), then erases and writes flash with A/B rootfs banking. The analyzer records this evidence in `analysis/reprogramming.json`.

See [firmware update](docs/firmware-update.md). Signature coverage and `BootSig`'s role remain unverified.

## Apple integration / CarPlay feasibility

Assessed in depth in [CarPlay feasibility](docs/carplay-feasibility.md), backed by `analysis/carplay.json` and `analysis/hmi_plugin.json`:

- **USB-host and the wired-CarPlay transport primitives are present** (host-controller strings; `cdc_ncm`, `asix`, `cdc_ether`, `snd-usb-audio` modules). No USB gadget/OTG.
- **Apple support is iPod/iAP1 only** (`KdvIpdCt.ko`, `libipas_apc.so`); there is **no iAP2, CarPlay or AirPlay** anywhere in the image — the stack is absent, not merely disabled.
- The HMI exposes **no application-plugin hook** (tool-backed, identical on both versions): the only dynamic-plugin system present is GStreamer in the media process.

So a native receiver would mean adding the whole CarPlay stack as a userspace payload, gated on two unsolved blockers — **a shell on the unit** (root) and **Apple MFi credentials** — neither of which is firmware signing (there is no secure boot). An external receiver remains open, pending a check of the video-input, AUX-audio and control-bus surface.

## Roadmap

- [x] Map the KWI container and verify component boundaries.
- [x] Inventory files, libraries and drivers.
- [x] Compare firmware copies and investigate the OS mismatch.
- [x] Map the operating system: root filesystem, boot/init flow, accounts and auth.
- [x] First-pass CarPlay feasibility: stack presence, USB role, HMI plugin hooks.
- [ ] Trace graphics, audio and input paths (for the external-receiver option).
- [ ] Investigate root/shell access (serial console, root password hash, boot paths).
- [ ] Verify findings on a spare unit.

See the [project roadmap](TODO.md) and [analyzer checklist](kwi_analyzer/TODO.md).

## References

- [Renesas R-Mobile A1 product specifications](https://www.renesas.com/en/document/pre/product-specifications-r-mobile-a1-series)
- [UIEvolution and Toyota/Lexus announcement (2013)](https://www.prweb.com/releases/uievolution_powers_toyota_entune_app_suite_and_lexus_enform_/prweb11168215.htm)
- [Apple CarPlay for automakers](https://developer.apple.com/carplay/) and [Developing CarPlay Systems](https://developer.apple.com/videos/play/wwdc2016/722/)
- [BMW NBT CarPlay / Android Auto community project](https://github.com/valinet/nbt-aacp)
- [KarpelesLab/kwi](https://github.com/KarpelesLab/kwi)
- [Denso Toyota/Lexus open-source software disclosures](https://www.denso.com/global/en/opensource/ivi/toyota/navi_2013model/)
- [Tencent Keen Security Lab, Experimental Security Assessment on Lexus Cars (2020)](https://keenlab.tencent.com/en/2020/03/30/Tencent-Keen-Security-Lab-Experimental-Security-Assessment-on-Lexus-Cars/) — 2017 NX300 AVN (R-Car M2 DCU), corroborates A/B update banking and uCOM reprogramming
