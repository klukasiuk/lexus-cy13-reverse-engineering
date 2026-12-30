# Lexus CY13 roadmap

## KWI reverse engineering

- [x] Identify the [KWI component table](docs/firmware-format.md) and verify all 12 component boundaries in this sample.
- [x] Build a read-only [KWI analyzer](kwi_analyzer/kwi_analyzer.py).
- [x] Verify eight GZIP archives and the kernel image CRCs.
- [x] Document the OS component's failed integrity check.
- [x] Identify the kernel, applications, drivers and libraries in the sample.
- [x] Map the full KWI header byte by byte, including gaps and zero-filled regions.
- [x] Document each field in the 92-byte component metadata records.
- [x] Check whether the 12-byte prefixes encode record counts and payload sizes.
- [x] Map the additional records between each component prefix and its payload.
- [x] Investigate the apparent 256-byte directory records in `Middle ware`.
- [x] Label each field as confirmed, inferred or unknown in the [format notes](docs/firmware-format.md).
- [ ] Check the [unverified KWI fields](kwi_analyzer/TODO.md#pending-verification) against another firmware version.
- [ ] Add automated tests for the KWI parser and extraction.
- [ ] Compare the OS component with a second copy of the same firmware version.
- [ ] Extract the filesystems and keep unverified OS data separate.
- [ ] Trace how the UI, display, media, audio and USB components work together.
- [ ] Compare firmware versions and document remaining unknowns.

See the [analyzer checklist](kwi_analyzer/TODO.md) for implementation details.

## Long-term KWI research

- [ ] Reconstruct the filesystem directory structure.
- [ ] Map ELF executables and their shared library dependencies.
- [ ] Trace the boot sequence and application startup order.
- [ ] Document how processes communicate (IPC).
- [ ] Reverse engineer the MUI and MRA resource formats.
- [ ] Trace graphics rendering, audio routing and input handling.
- [ ] Document USB, Bluetooth and existing Apple device integration.

## CarPlay feasibility

Start this assessment once the KWI findings are documented.

- [ ] List what CarPlay needs for USB, authentication, video, audio and input.
- [ ] Compare those requirements with the KWI findings and flag gaps.
- [ ] Compare a native app with an external receiver.
- [ ] Use a spare head unit to verify assumptions that firmware alone cannot confirm.
- [ ] Document which approach is feasible, what blocks it and what remains untested.
