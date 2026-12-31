# Lexus CY13 Reverse Engineering

Reverse engineering the 2013 Lexus Display Audio firmware. The goal is to understand the KWI format, then assess CarPlay feasibility.

**Status**

Two versions of the 2013 `13LHDAEU` Display Audio firmware are analyzed in depth — `CC83` (`LE.40.41`) and `CC00` (`LE.23.92`) — and this family's KWI container is mapped end to end. Comparing the two versions resolved the remaining header unknowns (see [the container format](docs/firmware-format.md)). No hardware access or working CarPlay receiver yet.

Other Toyota/Lexus firmware uses different KWI containers (the `RPRO` family and `VD12105C`); those are out of scope here and noted only for context in [KWI container families](docs/kwi-versions.md).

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

A second version, `13LHDAEU-CC00` (`LE.23.92`), is also analyzed. The two share this container exactly and differ only in per-version values; comparing them confirmed the header fields below.

The hardware identification comes from driver metadata. It still needs physical verification.

## KWI container

The [component table](docs/firmware-format.md) starts at `0x15F5`. Each entry stores a length and an offset relative to `0x16E5`. All 12 ranges match this sample.

| Component | Stored bytes | Observation |
| --- | ---: | --- |
| SH Base | 903,056 | Binary component |
| Middleware | 971,076 | 19 path records followed by GZIP/TAR |
| Operating System | 38,462,427 | GZIP integrity mismatch |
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

**The OS component fails CRC and size checks.** It decodes to 32 bytes more than declared, localized to two alignment shifts (+22 and +10 bytes) at `cacerts` and `JOHAB.gz`. The cause is unknown but **build-specific** — the `CC00` version's OS is GZIP-valid. Treat recovered `CC83` OS files as unverified.

## System and graphics

- Linux 2.6.35.7 with BusyBox, glibc and SysV startup scripts.
- `PROC_HMI` links to EGL, OpenGL ES 1.x and OpenVG.
- The firmware includes UIEvolution's UIEngine. Its role in the main UI is unclear.
- 266 of 267 MUI screen files suggest an 800 x 480 display.
- 59 [MRA archives](docs/gui-resources.md) contain 4,944 PNGs, 734 MCA, 25 MCM and 20 MCT files.

See the [startup sequence](docs/startup-sequence.md), [system processes](docs/system-processes.md) and [shared libraries](docs/shared-libraries.md).

## Media pipeline

- `PROC_MMP` uses GStreamer 0.10 and a proprietary display sink.
- OpenMAX configuration lists a Renesas H.264 decoder.
- The display sink accepts NV12 video.
- `PROC_AUDIO` and `PROC_MMP` use ALSA for playback and capture.

Playback latency, display ownership and audio routing still need hardware tests.

## Connectivity and authorized development access

- The OS includes OpenSSH 5.4p1 and SFTP.
- Runlevel 3 is the default. All seven runlevels have SSH stop links.
- DHCP is configured for `usb0`, `usb1` and `wlan0`. Automatic startup is disabled.
- USB Ethernet drivers are present. Port support and connectivity remain unverified.

See [SSH and networking](docs/ssh-and-networking.md) and [kernel drivers](docs/kernel-drivers.md).

## Firmware update

The resident updater is `PROC_REPRO`. It locates a `.kwi` image on CD, SD or eMMC, parses a per-module offset/size table, checks a checksum and an RSA-PSS signature (in `libsecurity.so`), then erases and writes flash with A/B rootfs banking. The analyzer records this evidence in `analysis/reprogramming.json`.

See [firmware update](docs/firmware-update.md). Signature coverage and `BootSig`'s role remain unverified.

## Apple integration / CarPlay feasibility

The firmware includes iPod support, `KdvIpdCt.ko` and `libipd_ct.so`. These files alone cannot confirm CarPlay compatibility.

The scan found no recognizable CarPlay, iAP2 or AirPlay strings. A native receiver and an external receiver both remain open research options.

## Roadmap

- [x] Map the KWI container and verify component boundaries.
- [x] Inventory files, libraries and drivers.
- [x] Compare firmware copies and investigate the OS mismatch.
- [ ] Trace startup, graphics, audio and input.
- [ ] Verify findings on a spare unit.
- [ ] Assess CarPlay feasibility.

See the [project roadmap](TODO.md) and [analyzer checklist](kwi_analyzer/TODO.md).

## References

- [Renesas R-Mobile A1 product specifications](https://www.renesas.com/en/document/pre/product-specifications-r-mobile-a1-series)
- [UIEvolution and Toyota/Lexus announcement (2013)](https://www.prweb.com/releases/uievolution_powers_toyota_entune_app_suite_and_lexus_enform_/prweb11168215.htm)
- [Apple CarPlay for automakers](https://developer.apple.com/carplay/) and [Developing CarPlay Systems](https://developer.apple.com/videos/play/wwdc2016/722/)
- [BMW NBT CarPlay / Android Auto community project](https://github.com/valinet/nbt-aacp)
- [KarpelesLab/kwi](https://github.com/KarpelesLab/kwi)
- [Denso Toyota/Lexus open-source software disclosures](https://www.denso.com/global/en/opensource/ivi/toyota/navi_2013model/)
- [Tencent Keen Security Lab, Experimental Security Assessment on Lexus Cars (2020)](https://keenlab.tencent.com/en/2020/03/30/Tencent-Keen-Security-Lab-Experimental-Security-Assessment-on-Lexus-Cars/) — 2017 NX300 AVN (R-Car M2 DCU), corroborates A/B update banking and uCOM reprogramming
