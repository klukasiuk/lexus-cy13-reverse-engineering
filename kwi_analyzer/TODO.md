# KWI analyzer roadmap

## Analyzer reliability

- [x] Refactor the analyzer and verify that all 12 exports and both reports remain identical.
- [ ] Test valid and malformed KWI files, extraction limits and repeated batch runs in CI with synthetic data.
- [ ] Version the JSON schema and document validation states, limits and hashes for stored and exported files.
- [ ] Show progress, record component failures and mark incomplete runs.

Keep `python kwi_analyzer/kwi_analyzer.py` as the single command for processing all files in `kwi_source/` and generating every output.

## Extraction and recovery

- [ ] Support optional GZIP headers and distinguish CRC, size, truncation, extra member and trailing data errors.
- [ ] Keep the original OS component and compare unverified recovery results with the [documented size mismatch and TAR header count](../README.md#kwi-container).
- [ ] Extract TAR files within each component folder, enforce size and entry limits, and skip unsafe or conflicting paths.
- [ ] Record original and exported paths, sizes, hashes, validation results and reasons for skipped entries.

## Long-term firmware analysis

- [ ] Identify ELF architecture, byte order, interpreter, build ID, symbols and [shared library dependencies](../docs/shared-libraries.md).
- [ ] List startup scripts, executables, kernel modules, configuration files and UI resources by component.
- [ ] Compare components and files across firmware versions and flag incomplete inventories before reporting removals.
