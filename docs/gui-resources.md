# GUI resources

Run `python kwi_analyzer/kwi_analyzer.py`. Open the new run's `analysis/mra/` directory. Earlier runs keep their original layout.

## MRA layout

The first little-endian uint32 gives the entry count. Each entry contains a uint32 filename length, filename bytes, uint32 payload length and payload bytes. All 59 archives in the sample parse through the last byte.

| Signature | Entries |
| --- | ---: |
| PNG | 4,944 |
| MCA_ | 734 |
| MCM_ | 25 |
| MCT_ | 20 |

The analyzer recognizes the three proprietary signatures but does not decode their contents. It checks PNG chunk boundaries and CRCs without rendering pixels.

## Reports

- `resources/` contains original payloads grouped by archive. Unknown signatures are preserved. Unsafe names, collisions and malformed PNGs are reported and skipped.
- `archives.json` lists member paths, offsets in the decoded GUI TAR, sizes, hashes and entry counts.
- `resources.json` lists each payload's zero-based ID, byte offset within its MRA, size, hash and output path relative to this folder. PNG entries include dimensions, color type and bit depth.
- `duplicates.json` maps repeated SHA-256 hashes to resource IDs. The sample contains 3,212 distinct payloads and 1,633 duplicate groups.
- `statistics.json` summarizes extraction and errors.
- `mui_references.json` lists candidate resource names, byte offsets within each MUI and matching resource IDs.

## Screen references

The scan found length-prefixed filenames in 265 of 267 MUI files. Each screen and filename pair counts once, even if the filename occurs several times.

| Exact filename matches | Pairs |
| --- | ---: |
| One entry | 15 |
| Multiple entries with identical content | 3,593 |
| Multiple entries with different content | 2,400 |
| No matching entry | 411 |

A missing match means the literal name was absent from the MRA inventory. A matching name alone cannot establish which variant the UI loads. The scan does not interpret layout or rendering instructions.

## MUI screen layouts

The same run writes `analysis/mui/screens.json` and `analysis/mui/statistics.json`. All 267 files have a readable length-prefixed ASCII identifier at offset 56. Of those, 258 match the filename stem. The two little-endian 32-bit values at offsets 20 and 24 suggest a canvas of 800 x 480 in 266 files and 1024 x 1024 in `Text01.mui`.

The analyzer found 15,411 candidate bitmap records. Another 182 PNG filename occurrences did not fit this layout. These counts include repeated filenames within a screen.

| Byte position | Candidate interpretation |
| --- | --- |
| Filename start minus 32 and 28 | Signed 32-bit X and Y following a length-prefixed label |
| Filename start minus 8 | 32-bit tag equal to 6 |
| Filename start minus 4 | 32-bit filename length |
| Filename end plus 20 | Two 32-bit dimensions (`size32`) |
| Filename end plus 28 | Two 32-bit values equal to 2 and 5 |
| Filename end plus 52 | Two 16-bit dimensions (`size16`) |

All positions use little-endian values. Filename end means the first byte after the name. Resource IDs refer to `analysis/mra/resources.json`. The two match lists retain every same-name PNG with matching dimensions.

Of 14,833 records with filename matches, 11,948 match PNG dimensions using `size32` and 10,828 using `size16`. These sets overlap. Differences may reflect cropping or scaling.

Of 514 records with an 800 x 480 packed size, 502 have coordinates (-400, 240). This suggests a centered origin with positive Y upward. Parent transforms, anchors and draw order remain unknown.
