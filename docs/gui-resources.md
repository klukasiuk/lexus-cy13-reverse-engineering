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
