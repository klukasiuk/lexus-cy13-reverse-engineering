# KWI containers: the 13CY LHDAEU format, and how others differ

[Project overview](../README.md) · [CY13 container format](firmware-format.md) · [VD12105C notes](vd12105c.md)

This project targets the **2013 CY13 Lexus Display Audio firmware**, whose updates use the `LHDAEU` KWI container. This note records the `LHDAEU` versions analyzed and what comparing them established; other Toyota/Lexus containers are summarized only briefly, for context. Findings come from header parsing and magic-byte scans; values are **confirmed**, **inferred**, or **unknown** as marked.

## 13CY / LHDAEU — the target

Two versions of the `13LHDAEU` Display Audio firmware have been analyzed:

| Version | Model ID | Firmware | Size (bytes) | SHA-256 (prefix) |
| --- | --- | --- | ---: | --- |
| CC83 | `13LHDAEU-CC03` | `LE.40.41` | 168,670,334 | `caf7d01a…` |
| CC00 | (empty) | `LE.23.92` | 164,570,685 | `57220fef…` |

Both use the same container: the first header word points to `FF FF 00 00` immediately before a 12-row component table; `filesize@4` equals the real size; a fixed run of twelve 92-byte descriptors carries the `LDA`/`TEST` markers and the version word; component prefixes hold little-endian segment records; components are GZIP + TAR. The full byte map is in [the CY13 container format](firmware-format.md).

**Comparing CC83 and CC00 resolved the header fields that one sample left open:**

- **Version word** — the header word is a **BCD-packed version**: `0x4041` = 40.41 (CC83), `0x2392` = 23.92 (CC00), matching each build's `LE.xx.yy`.
- **Marker** — it is simply `table − 4`, and its value **tracks the model length** (`0x15F1` for CC83's 13-byte model, `0x15E8` for CC00's empty 4-byte model). CC00's model field is empty.
- **Segment third-word** — a **fixed load/flash address**: `Boot` (`0x10000`/`0x80000`/`0xA0000`) and `BootSig` (`0x3FFE0`/`0x7F0000`) are identical across both versions despite differing sizes and order — addresses, not sizes.
- **Component order is version-specific** — the set of twelve is fixed, but CC00 places `Boot` first where CC83 places it second-to-last; the analyzer reads the order from the descriptors.
- **`LDA`/`TEST`** — present in both at the model-shifted offsets → structural markers, not version data.
- **OS CRC anomaly is build-specific** — CC83's Operating System fails its GZIP CRC/ISIZE (localized to +22/+10 byte shifts at `cacerts`/`JOHAB.gz`), but **CC00's OS is GZIP-valid**, so the mismatch belongs to the `CC83`/`LE.40.41` build, not the format. (Two independent copies of CC83 are byte-identical, so within that build it is reproducible, not a dump artifact.)
- **`BootSig`** — a per-build `[uint32 length][16-byte MD5]` manifest (not an RSA signature); the lengths track each build's SH-side payload sizes, with version-specific values.

The analyzer derives the table and descriptor offsets from the marker and model length, so its `lexus-cy13-observed-v1` profile accepts the whole `LHDAEU` family and reports the version. The one field still open is the exact SH-side data behind the `BootSig` MD5 manifest, which needs the on-device SH flash image.

## Other containers (context, out of scope)

The same project directory accumulated firmware for other head units. These use **different KWI containers**, are not the target, and the analyzer correctly declines them (reporting `profile: unknown`). The model-year prefix does not decide the container — a `13LHDAEU` and a `13TFDAEU` are both "13" yet differ.

- **RPRO family** — `13TFDAEU` (Auris, Fujitsu-Ten, two versions), `17TDT1EU`, `17TDTEEU`, `19TDT1NA`. The first header word points to an `RPRO` reprogramming table; the header is length-prefixed metadata with a changelog and update version; payloads are squashfs (TF) or GZIP (TDT), with parts apparently encrypted. No public tool unpacks it. External research (Tencent Keen Security Lab, 2020, [CVE-2020-5551](https://keenlab.tencent.com/en/2020/03/30/Tencent-Keen-Security-Lab-Experimental-Security-Assessment-on-Lexus-Cars/)) ties this generation to a Renesas R-Car M2 DCU and independently corroborates the A/B update banking and uCOM reprogramming seen in the LHDAEU `PROC_REPRO` strings.
- **VD12105C** — a 13CY image (variant VC03) in a third container: marker `0x10000`, 16-bit byte-swapped metadata, a GraphicDB, squashfs/cramfs. See [VD12105C notes](vd12105c.md).
- **13LWENNA-AB01** — a 13CY-era **navigation/map update** (a `LW`, North America unit), not a head-unit system image. Length-prefixed metadata in the RPRO style but with a `NAVI` table rather than `RPRO`, naming nav sections (`NAVI`, `NAVIAPL`, `NAVIOSPATCH1/2`) and map versions (`V15A8940`, `15.8310-15.8300`).

## Reproduction

Place samples in `kwi_source/` and run `python kwi_analyzer/kwi_analyzer.py`. Both `LHDAEU` versions parse as `lexus-cy13-observed-v1` and report their version; RPRO and VD samples report `profile: unknown` with a generic signature scan, the expected outcome for a non-LHDAEU container. Do not commit firmware or recovered binaries to the repository.
