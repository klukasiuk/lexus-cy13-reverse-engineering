"""Collect static reprogramming/update evidence from recovered ELF binaries.

The resident updater path is identified by literal strings and dynamic symbol
names present in recovered executables (chiefly `PROC_REPRO`). These are
presence observations only: they do not prove the update flow executes, and
they do not establish signature coverage or that an update would be accepted.
"""
import json
from pathlib import Path


class UpdateAnalyzer:
    # Indicator groups for the KWI reprogramming path. Each token is matched
    # literally in recovered ELF bytes. Grouped so the report explains what the
    # match suggests rather than listing raw strings alone.
    INDICATORS = {
        'kwi_reference': [b'LOADING.KWI', b'.kwi'],
        'checksum': [b'check sum error'],
        'signature_rsa_pss': [b'sysRsaPssVerify', b'sysSecGetSaVer'],
        'flash_erase': [b'fs_flm_Erase', b'ulEraseAdr', b'ulEraseSiz'],
        'module_table': [b'TgtFil', b'ulHeadSize', b'ulOffset'],
        'version_up': [b'VupStart', b'rprVup', b'NorVup', b'flashverup'],
        'ab_banking': [b'.ROOTFS/A/', b'.ROOTFS/B/'],
        'repro_xml': [b'<Repro>'],
        'update_media': [b'/mnt/cdrom/', b'/mnt/sd0/', b'mmcblk0p3'],
    }

    def __init__(self):
        self.findings = {}

    def observe(self, entry: dict, data: bytes) -> None:
        """Scan one recovered ELF's bytes for reprogramming indicators."""
        if not data:
            return
        hits = {}
        for group, tokens in self.INDICATORS.items():
            found = sorted({token.decode('latin1') for token in tokens if token in data})
            if found:
                hits[group] = found
        if hits:
            # Keep the first occurrence per path; archives contain one copy each.
            self.findings.setdefault(entry['path'], dict(
                component=entry['component'], integrity=entry['integrity'], indicators=hits))

    def write(self, folder: Path) -> None:
        records = [dict(path=path, **info) for path, info in sorted(self.findings.items())]
        (folder / 'reprogramming.json').write_text(
            json.dumps({'confidence': 'candidate', 'note':
                        'Presence of update-related strings and symbols. Not proof of execution or signature coverage.',
                        'binaries': records}, indent=2) + '\n', encoding='utf-8')
