# CY13 KWI container (observed variant)

[Documentation index](README.md)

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

## Observed layout

| Offset | Interpretation in this sample |
| --- | --- |
| `0x0000` | Big-endian 32-bit value `0x15F1` (relationship to table observed; official semantics unknown) |
| `0x0004` | Big-endian 32-bit value equal to file length |
| `0x0008` | Big-endian 32-bit model-string length |
| `0x000C` | ASCII model identifier |
| `0x10AC` | Component metadata; twelve observed records, stride 92 bytes |
| `0x15F5` | Component table; twelve pairs of LE uint32 (stored length, payload-relative offset) |
| `0x16E5` | Component-payload base |

Within each observed metadata record, the name begins at relative offset 0 (32-byte field) and the version at relative offset 48 (32-byte field). Both are NUL-terminated ASCII with possible surrounding spaces. The table ranges are contiguous and cover the sample through EOF. Other metadata fields and the meaning of the 12-byte component prefix remain unverified.

## Component table

| Component | Absolute offset | Stored bytes | GZIP status | TAR entries |
| --- | ---: | ---: | --- | ---: |
| SH Base | `0x000016E5` | 903,056 | Opaque | — |
| Middle ware | `0x000DDE75` | 971,076 | Opaque | — |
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

Eight observed blocks contain the GZIP magic at component offset +12. Seven pass CRC32 and ISIZE checks. The OS block fails both. Opaque components are not decoded by the current analyzer; the name `BootSig` by itself does not establish a signature algorithm or coverage.

## Operating System integrity anomaly

| Check | Stored | Computed |
| --- | --- | --- |
| GZIP CRC32 | `f5cc9844` | `c43840df` |
| GZIP ISIZE | 95,907,840 | 95,907,872 |

The decompressed stream is 32 bytes longer than declared. Earlier analysis recovered 6,943 candidate TAR headers passing header checksum checks, including headers shifted from normal block alignment. This does not establish a complete or authentic filesystem. The cause of the mismatch is unknown. The analyzer skips export of this invalid GZIP component. Do not install this copy based on these results.

## Kernel integrity

`./boot/uImage_T_LDA_EU_1M` is a legacy U-Boot uImage stored in the Kernel archive. Its header name is `Linux-2.6.35.7`, timestamp is `2016-05-30 22:32:31 UTC`, and declared payload is 1,841,092 bytes. Both the header and payload CRC32 match. These checks are not a digital signature or proof of authenticity.

## Reproduction

Use the repository's Python KWI analyzer with a locally held authorized sample. Compare the report's model, component table, SHA-256 and GZIP results against the values above. Review the analyzer's own documentation for arguments and supported formats. Do not commit the firmware, recovered binaries or proprietary archives to the repository.
