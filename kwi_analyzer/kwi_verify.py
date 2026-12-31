#!/usr/bin/env python3
"""Standalone KWI integrity check. Prints PASS or FAIL per check and exits
non-zero if any check fails. Run without arguments for every KWI file in
kwi_source, or supply one file.

This checks internal consistency only: the observed container layout, each
component's GZIP CRC32 and ISIZE, and the kernel uImage header and payload CRC.
It does NOT establish authenticity. It does not verify the RSA-PSS signature the
device's own updater (PROC_REPRO / libsecurity.so) checks, and a passing result
does not mean a firmware image is genuine or safe to install.
"""
from __future__ import annotations

import argparse
import mmap
from pathlib import Path
import sys
import tempfile

if __package__:
    from .kwi_container import parse_profile, analyze_prefix
    from .kwi_analyzer import (inflate, inspect_tar, inspect_damaged_tar, discover_inputs,
                               CHUNK_BYTES, MAX_DECOMPRESSED_BYTES)
else:
    from kwi_container import parse_profile, analyze_prefix
    from kwi_analyzer import (inflate, inspect_tar, inspect_damaged_tar, discover_inputs,
                              CHUNK_BYTES, MAX_DECOMPRESSED_BYTES)


def report(label: str, passed: bool, detail: str = '') -> bool:
    """Print one aligned result line and return the pass flag unchanged."""
    status = 'PASS' if passed else 'FAIL'
    print(f'  {status}  {label:<24} {detail}'.rstrip())
    return passed


def verify_component(data, row) -> list[bool]:
    """Return the pass flags for one component (empty when nothing to check)."""
    name = row['name']
    start, end = row['offset'], row['offset'] + row['stored_size']
    prefix = analyze_prefix(data, row)
    if not prefix['matches_sample_layout']:
        return [report(f'prefix {name}', False, 'unexpected prefix layout')]
    if not prefix['gzip_magic_present']:
        # SH Base, Boot and BootSig are opaque in this sample; nothing to check here.
        print(f'  ----  gzip {name:<19} opaque, no GZIP stream')
        return []
    results = []
    with tempfile.SpooledTemporaryFile(max_size=CHUNK_BYTES) as decoded:
        gzip = inflate(data, prefix['payload_offset'], end, decoded, MAX_DECOMPRESSED_BYTES)
        if gzip['status'] == 'valid':
            results.append(report(f'gzip {name}', True,
                                  f"crc {gzip['stored_crc32']}, isize {gzip['stored_isize']}"))
        else:
            detail = gzip.get('error', gzip['status'])
            if 'stored_crc32' in gzip:
                detail = (f"crc {gzip['computed_crc32']} vs stored {gzip['stored_crc32']}; "
                          f"isize {gzip['decompressed_size'] & 0xffffffff} vs stored {gzip['stored_isize']}")
            results.append(report(f'gzip {name}', False, detail))
            # When a full stream was still produced, localize the damage to the
            # member(s) it follows so the failure names the offending files.
            if gzip.get('decompressed_size'):
                try:
                    for region in inspect_damaged_tar(decoded).get('surplus_regions', []):
                        print(f"        +{region['net_shift_mod_512']} surplus bytes after "
                              f"'{region['after_member']}' (before '{region['before_member']}')")
                except (OSError, ValueError):
                    pass
        # The kernel uImage is a legacy U-Boot image inside the decoded Kernel TAR.
        if name == 'Kernel' and gzip['status'] == 'valid':
            for image in inspect_tar(decoded).get('uimages', []):
                ok = image['header_crc_ok'] and image.get('payload_crc_ok')
                results.append(report(f"uImage {image['name']}", bool(ok),
                                      f"header_crc={image['header_crc_ok']} payload_crc={image.get('payload_crc_ok')}"))
    return results


def verify_file(path: Path) -> bool:
    print(path.name)
    with path.open('rb') as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
        profile, error = parse_profile(data)
        if profile is None:
            report('container layout', False, error)
            return False
        checks = [report('container layout', True,
                         f"model {profile['model']}, {len(profile['components'])} components, contiguous to EOF")]
        for row in profile['components']:
            checks.extend(verify_component(data, row))
    passed = sum(checks)
    total = len(checks)
    print(f'RESULT: {"PASS" if all(checks) else "FAIL"} ({passed}/{total} checks passed)\n')
    return all(checks)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    project_root = Path(__file__).resolve().parents[1]
    parser.add_argument('firmware', nargs='?', type=Path, help='optional KWI file')
    firmware = parser.parse_args(argv).firmware
    source = project_root / 'kwi_source'
    firmware_paths = discover_inputs(source, firmware)
    if not firmware_paths:
        parser.error(f'no KWI files found in {source}')
    # Non-zero exit if any file fails any check, so this is usable in CI.
    return 0 if all(verify_file(path) for path in firmware_paths) else 1


if __name__ == '__main__':
    sys.exit(main())
