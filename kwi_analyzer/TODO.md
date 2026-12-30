# KWI analyzer roadmap

## Analyzer reliability

- [x] Refactor the analyzer and verify that all 12 exports and both reports remain identical.
- [ ] Test valid and malformed KWI files, extraction limits and repeated batch runs in CI with synthetic data.
- [ ] Version the JSON schema and document validation states, limits and hashes for stored and exported files.
- [ ] Show progress, record component failures and mark incomplete runs.

Keep `python kwi_analyzer/kwi_analyzer.py` as the single command for processing all files in `kwi_source/` and generating every output.

## Pending verification

- [ ] Determine why the first word points to `0x15F1`, four bytes before the table.
- [ ] Identify the roles of `LDA` and `TEST` across firmware samples.
- [ ] Determine what `0x4041` at offset `0x59` represents.
- [ ] Verify descriptor field widths and byte order against another version.
- [ ] Determine the purpose of the 256 bytes of `0xF0` before the marker target.
- [ ] Determine whether the 144 zero bytes after the table are padding or unused entries.
- [ ] Verify whether the prefix record count occupies one or two bytes.
- [ ] Identify the apparent 16-bit field at prefix offset `+0x02`.
- [ ] Check whether prefix offset `+0x04` indicates GZIP compression across versions.
- [ ] Identify the third 32-bit word in each segment record. Checksum hypothesis ruled out (both CRC variants, Adler32, sum, length); values look like load/flash addresses. Confirm against another sample.
- [ ] Determine how the 19 middleware paths relate to the four TAR entries.
- [x] Locate both [OS archive alignment shifts](../docs/firmware-format.md#where-alignment-changes) and check nested GZIP streams.
- [ ] Compare the OS CRC failure and 32-byte size mismatch with an independent copy.

Record the evidence in the [format notes](../docs/firmware-format.md) and remove the matching code TODO when verified.

## Extraction and recovery

- [x] Inventory archive metadata and [startup evidence](../docs/ssh-and-networking.md) separately for each component.

- [ ] Support optional GZIP headers and distinguish CRC, size, truncation, extra member and trailing data errors.
- [ ] Keep the original OS component and compare unverified recovery results with the [documented size mismatch and TAR header count](../docs/firmware-format.md#where-alignment-changes).
- [ ] Extract TAR files within each component folder, enforce size and entry limits, and skip unsafe or conflicting paths.
- [ ] Record original and exported paths, sizes, hashes, validation results and reasons for skipped entries.

## GUI resources

- [x] Extract and inventory [MRA resources](../docs/gui-resources.md) and group identical payloads.
- [x] Match length-prefixed MUI filenames to MRA entries.
- [x] Map candidate MUI bitmap records and compare both size pairs with PNG dimensions.
- [ ] Verify the coordinate origin, parent transforms, scaling and draw order.
- [ ] Investigate PNG references outside the candidate bitmap layout.
- [ ] Determine how screens select between different payloads with the same name.
- [ ] Investigate missing filenames and names containing `#`.
- [ ] Decode MCA, MCM and MCT structures.

## Long-term firmware analysis

- [x] Identify ELF architecture, byte order, interpreter, build ID, symbols and [shared library dependencies](../docs/shared-libraries.md).
- [ ] List startup scripts, executables, kernel modules, configuration files and UI resources by component.
- [ ] Compare components and files across firmware versions and flag incomplete inventories before reporting removals.
