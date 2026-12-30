# Lexus CY13 Reverse Engineering

An independent research project investigating the 2013-generation Lexus Display Audio (CY13 / 13CY-era) infotainment platform, with the long-term goal of developing native homebrew applications and evaluating the feasibility of Apple CarPlay integration.

**Status: early reverse engineering — no working homebrew or CarPlay implementation yet.**

This repository documents observations from a single European Display Audio firmware sample. It does not establish that all CY13/15CY units use the same hardware or software. No firmware, proprietary binaries, private keys, credentials, or modified update packages are distributed here.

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
| CPU ABI | ARMv7, 32-bit EABI; dynamic loader `/lib/ld-linux.so.3` |
| Likely SoC | Renesas R8A7740 (R-Mobile A1); inferred from GPU driver build identifiers, not a physical inspection |
| Likely GPU | PowerVR SGX540, consistent with the inferred SoC |

The supplied update notes describe Display Audio configurations without Mark Levinson and without integrated factory navigation, or with a CY13 navigation expansion module. Applicability to other hardware revisions must be verified independently.

## KWI container

Unlike the later RedBend package investigated separately, this sample exposes a readable component table. The table at `0x15F5` contains twelve pairs of little-endian 32-bit values (stored length, payload-relative offset). Component data begins at `0x16E5`. These offsets have been checked against the actual block boundaries of **this sample only**.

| Component | Stored bytes | Observation |
| --- | ---: | --- |
| SH Base | 903,056 | Binary component |
| Middleware | 971,076 | Binary component |
| Operating System | 38,462,427 | GZIP/DEFLATE; partial recovery only, integrity mismatch |
| Kernel | 1,829,692 | GZIP/TAR, U-Boot uImage |
| Device Driver | 15,307,040 | GZIP/TAR |
| Navigation | 157 | GZIP/TAR containing directories only |
| Bluetooth | 623,150 | GZIP/TAR |
| Audio | 20,983,860 | GZIP/TAR, also contains core application executables and libraries |
| GUI | 17,694,740 | GZIP/TAR |
| Voice Recognition | 71,508,187 | GZIP/TAR |
| Boot | 381,000 | Binary component |
| BootSig | 88 | Binary component; purpose and signature coverage unverified |

The kernel image header CRC32 and payload CRC32 match. Seven GZIP component archives decompress with valid GZIP checks. The OS component's raw DEFLATE data is recoverable, but its GZIP CRC is incorrect and the decompressed byte count exceeds the declared size by 32 bytes. A scan recovered 6,943 valid TAR headers, including headers shifted from normal block alignment. This does **not** make the recovered filesystem complete or trustworthy. The cause of the mismatch is unknown; do not install this copy based on this research.

The original firmware has not been modified. No package rebuilding, signature bypass, or flashing has been attempted.

## System and graphics

The sample contains a conventional embedded Linux userspace (BusyBox, glibc, Upstart/SysV service configuration) and proprietary application processes such as `PROC_HMI`, `PROC_DISPLAY`, `PROC_UIEIF`, `PROC_MMP`, `PROC_AUDIO`, and `PROC_VRS`.

Direct ELF dependencies establish the use of EGL, OpenGL ES 1.x and OpenVG in the HMI. OpenGL ES 2.0, GTK 2, X11, Cairo and associated libraries are also present, but presence alone does not establish use by the main interface. No Qt framework was identified in the inspected components.

`libuieplayer.so` identifies itself as **UIEngine for Automotive** by UIEvolution. Its exported entry points include player initialization, start/stop, repaint, keyboard, pointer, rotary switch and native extension/invoke-app interfaces. Function signatures and integration requirements remain unknown. UIEngine's presence does not establish that it powers the entire native interface.

The recovered GUI archive contains:

- 267 binary `.mui` screen definition files; 266 have candidate dimensions of 800 x 480 in their headers.
- 59 `.mra` archives; their length-prefixed entries parse to 5,723 resources, including 4,944 PNG images.
- 57 XML files, 15 OpenType fonts, and proprietary animation/model/texture resources.

GPU kernel modules include `pvrsrvkm.ko` and `shmobilelfb.ko`. A GPU driver build path identifies `r8a7740_linux`, which is strong evidence for the R-Mobile A1 platform. Physical hardware verification is still needed.

## Media pipeline

The most promising finding for a projection receiver is the existing media path:

- GStreamer 0.10, including `libgstomx.so`, `libgstapp-0.10.so`, and `libgstdispctrlsink.so`.
- `gst-openmax.conf` registers `omx_h264dec` with `OMX.RENESAS.VIDEO.DECODER.H264` through `libomx_service.so`.
- The same configuration registers Renesas AAC, MP3, WMA, MPEG-4 and VC-1 decoders.
- The proprietary display sink accepts NV12 YUV frames and imports display-management functions.
- `PROC_MMP` imports GStreamer pipeline functions and uses the display sink.
- `PROC_AUDIO` and `PROC_MMP` import ALSA PCM playback and capture functions. Voice recognition and audio routing components are also present.

This suggests a possible path from a compatible receiver to the existing H.264 decoder and display sink rather than implementing a software decoder. Actual throughput, codec profiles, buffering, display ownership, audio mixing, microphone routing and coexistence with stock features must be tested on a spare unit.

## Connectivity and authorized development access

- OpenSSH 5.4p1, SFTP and BusyBox Telnet service files are present in the recovered OS data.
- The default runlevel is 3; `K25sshd` links are present in the SysV runlevel directories, indicating SSH is not normally started by those runlevels.
- `usb0`, `usb1` and `wlan0` have DHCP configuration with automatic startup disabled.
- USB Ethernet drivers `asix.ko`, `cdc_ether.ko`, `usbnet.ko`, `cdc_ncm.ko` and `mccildkcdcncm.ko` are present. Supported public USB ports, runtime enumeration and connectivity are unverified.
- The OS includes a conditional serial console configuration. Neither its physical connector nor an authorized shell session has been established.

Access to the real unit remains unverified. For development, an authorized local shell or SSH session on an isolated bench unit would accelerate deployment, logs and debugging. SSH is not a requirement for the runtime projection protocol. Do not expose this old software stack to the internet or a shared network.

## Apple integration / CarPlay feasibility

The firmware contains iPod integration, `com.apple.mobileipod`, and `KdvIpdCt.ko`, described by its module metadata as **IPod Certification Control IC Driver**, credited to MICWARE CO., LTD. A companion `libipd_ct.so` is also present. These are leads for identifying the accessory certification hardware, **not proof** of an installed or modern CarPlay-compatible authentication chip.

No recognizable `CarPlay`, `com.apple.carkit`, `iAP2` or `AirPlay` strings were found in the recovered components during the static scan. Absence of strings is not proof of absence of functionality. The `mfi_drv_app_*` functions observed in other processes belong to a Renesas-related runtime interface; their names alone should not be treated as evidence of Apple's MFi protocol.

A native receiver is therefore not a confirmed hidden feature. A viable implementation would require a compatible, authorized CarPlay receiver, transport, video and audio integration, input mapping, session handling and robust coexistence with factory functions. Apple provides vehicle-system integration through its MFi program. An external compatible receiver could be an alternative experimental architecture.

The BMW NBT community project is a useful architectural comparison, not a drop-in port: it targets QNX/x86, whereas this Lexus sample uses Linux/ARM. A Lexus-specific media, input and HMI backend would be necessary.

## Roadmap

- [x] Identify the firmware sample and component table.
- [x] Validate kernel image checksums and recover readable archives.
- [x] Identify major graphics, media, audio and network components.
- [x] Identify iPod certification driver evidence.
- [ ] Document sample-specific KWI, MUI and MRA formats and produce reproducible read-only analysis tools.
- [ ] Compare independent firmware versions and investigate the OS integrity discrepancy.
- [ ] Identify actual hardware on a spare, isolated bench unit; preserve originals and a recovery path.
- [ ] Establish authorized development access.
- [ ] Test a benign graphics application and a test H.264 stream against the existing display pipeline.
- [ ] Test audio and input integration without changing safety-relevant vehicle behavior.
- [ ] Evaluate compatible receiver integration and stock HMI coexistence.

Tooling direction: Python for host-side analysis and tests; C/C++ for target-side prototypes. This initial repository contains documentation only.

## References

- [Renesas R-Mobile A1 product specifications](https://www.renesas.com/en/document/pre/product-specifications-r-mobile-a1-series) — platform/GPU and media capabilities; hardware inference is not verification.
- [UIEvolution and Toyota/Lexus announcement (2013)](https://www.prweb.com/releases/uievolution_powers_toyota_entune_app_suite_and_lexus_enform_/prweb11168215.htm) — historical context.
- [Apple CarPlay for automakers](https://developer.apple.com/carplay/) and [Developing CarPlay Systems](https://developer.apple.com/videos/play/wwdc2016/722/) — official integration context.
- [BMW NBT CarPlay / Android Auto community project](https://github.com/valinet/nbt-aacp) — comparative reference only.
- [KarpelesLab/kwi](https://github.com/KarpelesLab/kwi) — separate Panasonic/Aisin KWI research; compatibility with this sample is not established.
- [Denso Toyota/Lexus open-source software disclosures](https://www.denso.com/global/en/opensource/ivi/toyota/navi_2013model/) — source packages for some period systems, not confirmed to match this sample.

## Scope and contributions

Independent, unaffiliated research. Lexus, Toyota and Apple trademarks belong to their respective owners. Keep research read-only where possible, use a spare isolated unit, and preserve a safe recovery path. Do not upload proprietary firmware, keys or credentials, or test experimental software on a vehicle in motion. Reports should include the exact model ID, firmware version, hardware revision, and whether an observation is from static analysis or an actual test. Prefer reproducible evidence over guesses.
