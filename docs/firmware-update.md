# Firmware update (reprogramming)

[Project overview](../README.md) · [System processes](system-processes.md)

Evidence for how a KWI update is validated and applied, recovered statically from GZIP-valid Audio archives. The strings and dynamic symbol names are **confirmed** by direct read; their roles are **inferred**. Nothing here is a captured live update, and the presence of a check does not establish its coverage or that an update would be accepted.

## Updater process

`./opt/ftl/apl/PROC_REPRO` is the resident reprogramming process (registered in `ipasz.conf` as `PROC_REPRO`). It carries the full set of update indicators. The shared library `libIFLB_REPRO.so` exposes the `rpr*` / `Vup*` interface, which `PROC_SYSTEM`, `PROC_AUDIO` and `PROC_DISPLAY` link against. The RSA-PSS verification itself lives in `libsecurity.so`.

## Observed update flow (inferred)

| Stage | Evidence |
| --- | --- |
| Locate image | `LOADING.KWI`, `.kwi`; media `/mnt/cdrom/`, `/mnt/sd0/`, eMMC `mmcblk0p3` |
| Parse header | target-file header `TgtFil` / `ulHeadSize` and a per-module table of `ulOffset` + `ulSize` — the same (offset, size) shape as the KWI container |
| Versions | 4-character package/module names and 8-character version fields (`cCurVer`, `cNewVer`), matching the descriptor version width |
| Integrity | `check sum error`; GPS firmware uses `CRC16` (`fc_rup_GpsCalcFlashCRC16`) |
| Signature | **RSA-PSS** verification in `libsecurity.so` (`sysRsaPssVerify`, `sysSecGetSaVer`), reached via `PROC_REPRO` and `PROC_SYSTEM` |
| Erase / write | `fs_flm_Erase`, `ulEraseAdr`, `ulEraseSiz`; `NorVup` for NOR flash |
| Banking | dual A/B rootfs: `/mnt/sd0/.ROOTFS/A|B/flashverup/NFIMG.VER` |
| Reporting | an XML `<Repro>` protocol (ModelID, MapVersion, Packages, UpdateSystem, PacketSize) |

The RSA-PSS path indicates the update chain is cryptographically signed. This is consistent with the `BootSig` component name, but it does not establish which bytes are signed or how `BootSig`'s 88 bytes relate to the signature. The per-module offset/size and the erase address/size fields are consistent with the [address-like reading](firmware-format.md#component-prefixes) of the segment records' third word, but do not confirm it.

Separately, `PROC_SYSTEM` runs `tar zxvfm %s13PFBACKUPDB.KWI`, so a `.KWI`-named backup database is an ordinary gzip-tar; the `.kwi` / `.KWI` suffix is reused for more than the update container. `./opt/ftl/ModelId` holds `13LHDAEU-CC03`, matching the KWI header model ID; some binaries also reference a `13LHDAEU-BC00` variant.

## Reproduction

Run `python kwi_analyzer/kwi_analyzer.py`. The analyzer scans recovered ELF binaries for update indicators and writes `analysis/reprogramming.json`, grouping matches by purpose, with a count also in `summary.txt` and a `reprogramming` entry in `report.json`. It reads strings and symbol names only; it does not execute code or verify signatures.

## Outstanding verification

- [ ] Confirm which bytes the RSA-PSS signature covers and how `BootSig` participates.
- [ ] Recover and document the KWI update-header layout parsed by `PROC_REPRO`.
- [ ] Compare the update module table against the container component table across versions.
- [ ] Verify the A/B banking and media selection on authorized hardware.
