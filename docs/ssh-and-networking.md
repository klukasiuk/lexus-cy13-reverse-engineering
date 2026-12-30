# SSH and networking

## Static startup evidence

For sample `13LHDAEU-CC83_9999.kwi`, the recovered OS contains an SSH daemon and a SysV service script. The default runlevel is 3. All seven numbered runlevels contain a `K25sshd` link to that script. No corresponding SSH start link was observed.

The recovered runlevel script processes K links with the stop action and S links with the start action. The runlevel 3 directory link resolves to the directory containing the SSH stop link. This supports the conclusion that the standard SysV sequence does not start SSH.

The [Upstart jobs](system-processes.md#startup-sequence) explain how the SysV runner could be invoked without a direct wait entry in inittab. The network service has a start link at priority 15. Actual boot dispatch, network availability and authorized access remain unverified. The [OS integrity failure](firmware-format.md#operating-system-integrity-anomaly) limits conclusions from missing files.

## Reproduction

Run `python kwi_analyzer/kwi_analyzer.py`. Each component inventory in `analysis/report.json` points to a JSON Lines file under `analysis/inventories/`. This sample produces 2,067 entries from eight GZIP-valid archives and 6,943 unverified OS header candidates. Archive entries are separate observations, not a merged runtime filesystem.

Each record contains the original path, TAR type, permissions, numeric ownership, size, offset in the decoded archive, categories and any link target. Categories use names, mode bits and file signatures. Startup checks inspect at most the first 64 KiB of a regular file. A text match can occur in a comment. No scripts run and no links are followed.

## Outstanding verification

- [ ] Confirm the actual init and service manager using authorized runtime evidence.
- [ ] Compare the recovered startup records with an independent firmware copy.
- [ ] Verify which development interfaces the manufacturer supports for this unit.
