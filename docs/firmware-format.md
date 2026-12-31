# CY13 KWI container (observed variant)

[Project overview](../README.md)

This is a reverse-engineered layout for one sample, not the official KWI specification. Other KWI files may have entirely different layouts.

## Sample identity

| Field | Value |
| --- | --- |
| Filename | `13LHDAEU-CC83_9999.kwi` |
| Internal model ID | `13LHDAEU-CC03` |
| Component version | `LE.40.41` |
| Size | 168,670,334 bytes |
| SHA-256 | `caf7d01ae7d08266b18446a20cb0307abf0dacbeda7097df3bbe147fffe827aa` |
| Whole-file CRC32 (computed) | `507ca540` |

The supplied update notes concern European Display Audio configurations, not all CY13/15CY units. Filename and internal model ID differ; compatibility should not be inferred from naming alone.

A second LHDAEU version, `13LHDAEU-CC00` (`LE.23.92`), has since been compared against this sample. The two share the layout exactly and differ only in per-version values, which **confirmed several fields that a single sample left unknown** (noted below). CC00's model field is empty (model length 4, all zero) and its component order differs (`Boot` first), so the analyzer's `lexus-cy13-observed-v1` profile now derives the table and descriptor offsets from the marker and model length — rather than hardcoding them — and accepts the whole LHDAEU family.

## Observed layout

**Confirmed** means directly verified in this sample. **Inferred** means a value fits the proposed interpretation. **Unknown** means the bytes are recorded but their purpose remains open. These labels apply to field meanings, not firmware authenticity.

The analyzer records confidence in `header_map.txt`, `component_prefixes.json` and the prefix section of `report.json`.

| Offset | Interpretation in this sample | Confidence |
| --- | --- | --- |
| `0x0000` | Big-endian pointer to `FF FF 00 00`, four bytes before the component table. Its value tracks the model length (`0x15F1` here; `0x15E8` in `CC00`, whose model is 9 bytes shorter) | Confirmed |
| `0x0004` | Big-endian 32-bit value equal to file length | Confirmed |
| `0x0008` | Big-endian 32-bit model-string length | Confirmed |
| `0x000C` | ASCII model identifier | Confirmed |
| `0x0019` | Big-endian 1, possible block count | Inferred |
| `0x001D` | Big-endian 33, possible absolute offset to the block at `0x21` | Inferred |
| `0x0021` | Big-endian words 4 and 0, purpose unknown | Unknown |
| `0x0029` | Big-endian 32, possible width of the following string | Inferred |
| `0x002D` | `LDA` followed by 29 zero bytes | Unknown |
| `0x004D` | Seven candidate big-endian words; the fourth is a **BCD-packed version** (`0x4041` = 40.41 here; `0x2392` = 23.92 in `CC00`, matching each build's `LE.xx.yy`). The rest are 0 | Confirmed (version word) |
| `0x0069` | Big-endian 4096 matches the following region's size | Inferred |
| `0x006D` | `TEST` followed by 4,092 zero bytes | Unknown |
| `0x106D` | Big-endian 12 matches the component count | Inferred |
| `0x1071` | Twelve big-endian words matching absolute descriptor offsets | Inferred |
| `0x10A1` | Twelve 92-byte component descriptors | Confirmed |
| `0x14F1` | 256 repetitions of `F0`, purpose unknown | Unknown |
| `0x15F1` | `FF FF 00 00`, the four bytes the first word points to, immediately before the table | Confirmed |
| `0x15F5` | Component table; twelve pairs of LE uint32 (stored length, payload-relative offset) | Confirmed |
| `0x1655` | 144 zero bytes, purpose unknown | Unknown |
| `0x16E5` | Component-payload base | Confirmed |

The analyzer writes `header_map.txt` with inclusive byte ranges and raw hex. The map covers all 5,861 bytes before the payload. Candidate word boundaries and possible padding remain inferences from this sample.

### Component descriptors

The index values follow `0x10A1 + 92 × component index`. All twelve records share these relative offsets.

| Offset | Bytes | Observation | Confidence |
| --- | ---: | --- | --- |
| `+0x00` | 8 | Big-endian words 4 and 0, purpose unknown | Unknown |
| `+0x08` | 4 | Big-endian 32, likely name field width | Inferred |
| `+0x0C` | 32 | ASCII component name with zero fill | Confirmed |
| `+0x2C` | 12 | Big-endian words 4, 0 and 0, purpose unknown | Unknown |
| `+0x38` | 4 | Big-endian 32, likely version field width | Inferred |
| `+0x3C` | 32 | ASCII version with zero fill | Confirmed |

The block at `0x21` and all 12 component descriptors share the same first 56 bytes apart from the name slot. The words before the slot are 4, 0 and 32. The words after it are 4, 0 and 0. This supports a shared layout for the `LDA` and component names. The `LDA` and `TEST` markers appear in both versions at the model-shifted offsets, so they are structural, not version content. The word that differs for `LDA` is the BCD version (`0x4041` / `0x2392`), not a field width. None of the constant words distinguishes component type, size or compression.

The earlier map started at `0x10AC`. That byte is the final `0x20` of the apparent name width. ASCII whitespace trimming hid the misalignment. The first name begins at `0x10AD`.

The table ranges are contiguous and cover the sample through EOF. The 12-byte prefixes inside the payload are separate from these header descriptors. The component **set** is fixed (the same twelve names), but the **order** is version-specific: `CC00` places `Boot` first, where `CC83` places it second-to-last. Each descriptor's name pairs with the table row at the same index, so the analyzer reads the order from the descriptors rather than assuming it.

## Component table

| Component | Absolute offset | Stored bytes | GZIP status | TAR entries |
| --- | ---: | ---: | --- | ---: |
| SH Base | `0x000016E5` | 903,056 | Opaque | — |
| Middle ware | `0x000DDE75` | 971,076 | valid | 4 |
| Operating System | `0x001CAFB9` | 38,462,427 | invalid | — |
| Kernel | `0x02679394` | 1,829,692 | valid | 2 |
| Device Driver | `0x02837ED0` | 15,307,040 | valid | 746 |
| Navigation | `0x036D0FF0` | 157 | valid | 3 |
| Bluetooth | `0x036D108D` | 623,150 | valid | 4 |
| Audio | `0x037692BB` | 20,983,860 | valid | 298 |
| GUI | `0x04B6C2EF` | 17,694,740 | valid | 425 |
| Voice Recognition | `0x05C4C303` | 71,508,187 | valid | 585 |
| Boot | `0x0A07E3DE` | 381,000 | Opaque | — |
| BootSig | `0x0A0DB426` | 88 | Opaque | — |

Nine components contain GZIP streams. Eight pass CRC32 and ISIZE checks. The OS fails both. The other three components remain opaque. The name `BootSig` alone does not establish a signature algorithm or coverage.

## Component prefixes

The analyzer writes `component_prefixes.json` with absolute file offsets and raw prefixes. The following little-endian interpretation fits all 12 components in this sample. Field widths and meanings remain provisional.

| Relative offset | Bytes | Interpretation | Confidence |
| --- | ---: | --- | --- |
| +0 | 2 | Inferred record count. The high byte is always zero. | Inferred |
| +2 | 2 | Unknown value | Unknown |
| +4 | 4 | Possible GZIP flag. All nine GZIP streams have 1 and all three other payloads have 0. The OS has 1 despite failing integrity checks. | Inferred |
| +8 | 4 | Inferred payload length. Matches stored size minus prefix and records in every case. | Inferred |

| Component | Records | Payload start relative to component | Payload bytes |
| --- | ---: | ---: | ---: |
| SH Base | 1 x 12 | 24 | 903,032 |
| Middle ware | 19 x 256 | 4,876 | 966,200 |
| Boot | 3 x 12 | 48 | 380,952 |
| BootSig | 2 x 12 | 36 | 52 |
| Remaining eight | None | 12 | Stored size minus 12 |

Each 12-byte record contains three little-endian words. The first two describe a component-relative start and length. The resulting segments cover the payload without gaps or overlaps. The component-relative start and size are **confirmed** by contiguous coverage in this sample.

The third word is **not an integrity check**. Across all six segment records in `SH Base`, `Boot` and `BootSig` it matches neither CRC32 variant (`zlib.crc32` and `crc32 ^ 0xFFFFFFFF`) nor Adler32, byte sum or segment length computed over the segment bytes. Its values are round and mostly `0x10000`-aligned (`SH Base` `0x100000`; `Boot` `0x10000`, `0x80000`, `0xA0000`; `BootSig` `0x3FFE0`, `0x7F0000`), which reads as a load or flash-target address rather than a checksum. The second version supports this: in `CC00` the `Boot` third-words (`0x10000`, `0x80000`, `0xA0000`) and the `BootSig` third-words (`0x3FFE0`, `0x7F0000`) are **identical** to `CC83`, even though component sizes and order differ — exactly what fixed addresses would do, and not what sizes would do.

Each middleware record has a leading byte of **unknown** purpose (always zero) and a **confirmed** ASCII path beginning with `./` followed by zero fill. Their purpose is unknown. The 19 paths differ from the four TAR entries. The GZIP stream starts at absolute offset `0xDF181`. Its archive contains three directories and `./opt/ftl/boot/RTFM_SH4A_MA100_2nd.bin`. The analyzer retains both the original component and the decoded TAR.

## Operating System integrity anomaly

| Check | Stored | Computed |
| --- | --- | --- |
| GZIP CRC32 | `f5cc9844` | `c43840df` |
| GZIP ISIZE | 95,907,840 | 95,907,872 |

Python zlib and .NET DeflateStream produced the same 95,907,872 bytes (SHA-256 `35a4ca22f0f3b52b65d6eb3eae167c9b88efa1060c558f49b12e15f8b2eea486`). DEFLATE reaches its end with exactly eight bytes remaining, the GZIP trailer. There is no extra data after the trailer.

### Where alignment changes

The analyzer scans the unverified decoded bytes for TAR headers with valid header checksums. The 6,943 candidates form three runs. Offsets below refer to decoded bytes, starting at zero.

| Header offset modulo 512 | Headers | First header |
| ---: | ---: | --- |
| 0 | 145 | `./bin` |
| 22 | 5,187 | `./etc/pki/nssdb/secmod.db` |
| 32 | 1,611 | `./usr/share/i18n/charmaps/EBCDIC-FR.gz` |

- After `./etc/pki/java/cacerts`, the next header was expected at 5,545,472. The next checksum-valid candidate starts at 5,650,454. The gap is 104,982 bytes (205 blocks plus 22 bytes). Several NSS database path strings remain visible inside this gap.
- After `./usr/share/i18n/charmaps/JOHAB.gz`, the expected offset was 40,016,918. The next valid candidate starts at 40,016,928, another 10 bytes later.

Only these two preceding members have nonzero bytes in their declared padding. Of 680 regular members starting with GZIP magic, 679 passed single-stream validation. `JOHAB.gz` is incomplete at its declared length of 124,176 bytes. A separate in-memory check including the next ten bytes reached a GZIP data-check failure.

The analyzer records these two points as `surplus_regions` in the OS component's `unverified_tar_scan`, naming the member each shift follows and sampling the surplus bytes: 22 bytes (`9b1121578d6b…`) at the declared end of `./etc/pki/java/cacerts`, and 10 bytes (`ff025398…`) at the end of `./usr/share/i18n/charmaps/JOHAB.gz`.

Deleting those 32 surplus bytes restores the exact stored ISIZE (95,907,840) but **not** the stored CRC32 (`f5cc9844`): removing them at the declared content-ends yields `ae8d1c55`, and at the following 512-byte boundaries `cfd722c9`. So the length discrepancy is fully explained by these 32 bytes, yet the decoded content still differs from the original elsewhere; the change is **not** a clean, reversible 32-byte insertion. The surplus bytes at `cacerts` are high-entropy and `JOHAB.gz` is a malformed GZIP, consistent with content corruption rather than a splice.

The alignment changes account for the 32-byte discrepancy modulo 512 but do not identify the original bytes. The internal inconsistencies rule out an outer trailer typo as the sole issue. Header checksums do not validate file contents. Recovering the original requires an independent copy of the same version; do not attribute the cause from this sample alone.

The anomaly is **build-specific, not inherent to the format**: the second LHDAEU version `13LHDAEU-CC00` (`LE.23.92`) has a GZIP-valid Operating System component (CRC and ISIZE both pass). So the mismatch is particular to the `CC83` / `LE.40.41` build, not something every LHDAEU OS image carries. (Separately, two independent copies of `CC83` itself are byte-identical, so within that build it is reproducible, not a dump artifact.)

Run `python kwi_analyzer/kwi_analyzer.py` and inspect the OS component's `unverified_tar_scan` in `report.json`. The analyzer retains the original OS block as a binary file and discards the unverified decoded stream. Do not install this sample based on these results.

## Kernel integrity

`./boot/uImage_T_LDA_EU_1M` is a legacy U-Boot uImage stored in the Kernel archive. Its header name is `Linux-2.6.35.7`, timestamp is `2016-05-30 22:32:31 UTC`, and declared payload is 1,841,092 bytes. Both the header and payload CRC32 match. These checks are not a digital signature or proof of authenticity.

## BootSig

The `BootSig` component (88 bytes) is **not** an RSA signature — at 52 payload bytes it is far too small for one. Its payload parses as a small integrity manifest: records of a little-endian 32-bit length followed by a 16-byte (MD5-sized) digest, then a 12-byte trailer.

| Record | Length | MD5 |
| ---: | ---: | --- |
| 1 | 141,140 | `8c4385a250ecaa22d8cd6222cd668ff6` |
| 2 | 902,984 | `546dc31c111477c7de8be35598a7f52d` |

Trailer: `05840408b06678b70200a7bf`.

The analyzer (`kwi_analyzer/bootsig_analyzer.py`) hashes candidate ranges truncated to each record's length — over raw payloads, GZIP-decoded component data and the whole file — and found **no source** for either digest in this packaged sample. Record 2's length (902,984) is near the `SH Base` payload (903,032) but its MD5 does not match `SH Base` in any form tested.

So `BootSig` records lengths and MD5 digests of data that is not reproducible from the packaged `.kwi` in raw or decoded form — most plausibly the SH-side images (the `RTFM_SH4A` binary referenced in `Middle ware`) as written to flash, in a decrypted or relocated layout this container does not carry. This mirrors the [OS integrity anomaly](#operating-system-integrity-anomaly): the image embeds integrity references to a form of the data we do not have. Confirming coverage needs the SH-side flash image or another firmware version.

The second version behaves the same way with **version-specific values**: `13LHDAEU-CC00` has records of length 140,264 and 912,776 with different MD5s, still unmatched by any component. The second length tracks each build's `SH Base` payload closely (`CC00` 912,776 vs `SH Base` 912,848; `CC83` 902,984 vs 903,032), reinforcing that `BootSig` is a per-build manifest over the SH-side images. The 16-byte digests and the `BootSig` name do not by themselves fix MD5 as the only algorithm or prove which region each covers.

Run `python kwi_analyzer/kwi_analyzer.py` and inspect `analysis/bootsig.json`.

## Boot environment

The `Boot` component embeds a U-Boot default environment: a block of NUL-separated `KEY=VALUE` pairs. The strings are **confirmed** by direct read; the interpretations are **inferred**. The block is preceded by a pointer table and an `FF FF FF FF` marker rather than the `CRC32`-prefixed framing of a writable environment partition, so it appears to be the image's compiled-in `default_environment` and carries no environment CRC to validate here.

Selected entries:

| Key | Value | Observation |
| --- | --- | --- |
| `bootcmd` | `run sd_boot` | default boot path |
| `bootdelay` | `0` | no autoboot delay |
| `baudrate` | `115200` | |
| `con` | `console=ttyUSB0,115200 console=ttySC2,115200` | `ttySC2` is an SH SCIF serial port |
| `ddr` | `mem=512M` | 512 MiB system RAM (inferred) |
| `bootfile` | `uImage_T_LDA_EU_1M` | matches the uImage named in the Kernel archive |
| `sd_lboot` | `… ext2load ${uimg_dev} 44007fc0 /boot/uImage_T_LDA_EU_1M; bootm` | kernel load address `0x44007FC0` |
| `root_nt` | `root=/dev/nfs rw nfsroot=10.0.2.2:/usr/local/export` | NFS root |
| `root_emmc` | `root=${root_dev} rootfstype=ext3 ro rootwait` | eMMC / ext3 root |
| `root_cramfs` | `root=/dev/null rootflags=physaddr=0x00400000` | cramfs at physical `0x00400000` |
| `single_user` | `run init1; run sd_boot` | `init1` appends ` 1 no_qboot` → runlevel 1 |
| `network` | `run init2; run sd_boot` | appends ` 2 … ip=${ipaddr}` |
| `nfs_apl` | `run init4; run sd_boot` | NFS-mounted `./opt` via `opt_nfs_target` |
| `ipaddr` / `serverip` | `10.0.2.15` / `10.0.2.2` | QEMU default networking; suggests an emulator or bench workflow |

Other referenced load addresses include `0x00100000` (NOR `bootm`), `0x42000000` (`u-boot-emmc.bin`), `0x44000000` and `0x46000000` (initrd copy) and `0x43500000` (`tp_boot = go`).

No valid U-Boot `uImage` header is present in the raw KWI. The kernel uImage named above is stored compressed inside the Kernel archive, so its magic is not visible at the container level. These strings describe boot options the environment can select; which path a production unit uses, and whether the serial console or single-user mode is reachable, remain **unverified** without hardware.

Run `python kwi_analyzer/kwi_analyzer.py`. The analyzer records the full pair list under the Boot component's `boot_environment` in `report.json` and writes a companion `analysis/boot_environment.json`. It reads values only; it does not resolve `${var}` references or execute commands.

## Reproduction

Use the repository's Python KWI analyzer with a locally held authorized sample. Compare the report's model, component table, SHA-256 and GZIP results against the values above. Review the analyzer's own documentation for arguments and supported formats. Do not commit the firmware, recovered binaries or proprietary archives to the repository.
