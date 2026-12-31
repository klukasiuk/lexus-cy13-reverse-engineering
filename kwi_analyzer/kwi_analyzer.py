#!/usr/bin/env python3
"""Read-only Lexus CY13 KWI inspector. Python 3.10+, standard library only.

The CY13 profile is inferred from one firmware sample, not a published KWI
specification. Unknown variants get a generic scan, not guessed components.
Run without arguments for all KWI files in kwi_source, or supply one file.
Reports, components and per-archive filesystem inventories go under kwi_output.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import math
import mmap
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import tarfile
import tempfile
from typing import BinaryIO, Iterator
import zlib

if __package__:
    from .kwi_container import (Data, Record, MAGICS, COMPONENT_NAMES, PAYLOAD_OFFSET,
                                METADATA_OFFSET, TABLE_OFFSET, PREFIX_SIZE,
                                parse_profile, header_map, analyze_prefix)
    from .filesystem_analyzer import Inventory
    from .startup_analyzer import StartupAnalyzer
    from .mra_analyzer import analyze_mra
    from .elf_analyzer import ElfAnalyzer, MAX_ELF_BYTES
    from .update_analyzer import UpdateAnalyzer
    from .boot_analyzer import scan_boot_environment
    from .bootsig_analyzer import analyze_bootsig
    from .carplay_analyzer import CarPlayAnalyzer
    from .hmi_plugin_analyzer import HmiPluginAnalyzer
    from .rootfs_analyzer import RootfsAnalyzer
    from .initflow_analyzer import InitFlowAnalyzer
    from .credentials_analyzer import CredentialsAnalyzer
    from .bootpath_analyzer import analyze_boot_paths
else:
    from kwi_container import (Data, Record, MAGICS, COMPONENT_NAMES, PAYLOAD_OFFSET,
                               METADATA_OFFSET, TABLE_OFFSET, PREFIX_SIZE,
                               parse_profile, header_map, analyze_prefix)
    from filesystem_analyzer import Inventory
    from startup_analyzer import StartupAnalyzer
    from mra_analyzer import analyze_mra
    from elf_analyzer import ElfAnalyzer, MAX_ELF_BYTES
    from update_analyzer import UpdateAnalyzer
    from boot_analyzer import scan_boot_environment
    from bootsig_analyzer import analyze_bootsig
    from carplay_analyzer import CarPlayAnalyzer
    from hmi_plugin_analyzer import HmiPluginAnalyzer
    from rootfs_analyzer import RootfsAnalyzer
    from initflow_analyzer import InitFlowAnalyzer
    from credentials_analyzer import CredentialsAnalyzer
    from bootpath_analyzer import analyze_boot_paths

VERSION = '0.1.0'
# Payload decode formats. The KWI container layout lives in kwi_container.
# Fixed GZIP header with no optional fields. FLG follows ID1, ID2 and CM.
GZIP_HEADER_SIZE = 10
GZIP_FLAGS_OFFSET = 3
GZIP_TRAILER = struct.Struct('<II')  # CRC32 and uncompressed size modulo 2**32.
# Legacy U-Boot header: magic, six big-endian words, four IDs and a name.
UIMAGE_HEADER = struct.Struct('>4s6I4B32s')
HEADER_CRC_OFFSET = 4  # Immediately after the four-byte magic.

# Resource limits keep memory, temporary storage and report size bounded.
CHUNK_BYTES = 64 * 1024  # Stream in 64 KiB blocks.
MIB = 1024 * 1024
MAX_DECOMPRESSED_BYTES = 512 * MIB
MAX_TAR_ENTRIES = 100_000  # Stop enumerating unusually large archives.
MAX_SIGNATURE_HITS = 32  # Per signature, with a flag for additional hits.
TOP_EXTENSIONS = 30  # Keep the most frequent suffixes per archive.


def chunks(data: Data, start: int, end: int) -> Iterator[bytes]:
    for position in range(start, end, CHUNK_BYTES):
        yield data[position:min(end, position + CHUNK_BYTES)]


def hashes(data: Data, start: int, end: int) -> Record:
    sha256_digest = hashlib.sha256()
    crc32 = 0
    for block in chunks(data, start, end):
        sha256_digest.update(block)
        crc32 = zlib.crc32(block, crc32)
    return {'sha256': sha256_digest.hexdigest(), 'crc32': f'{crc32:08x}'}


def entropy(data: Data, start: int, end: int) -> Record:
    # Up to three non-overlapping 64 KiB samples: start, middle, end.
    size = end - start
    sample_size = min(CHUNK_BYTES, size // 3) if size >= 3 else size
    if not sample_size:
        return {'bits_per_byte': None, 'bytes_sampled': 0}
    offsets = sorted(set((start, start + (size - sample_size) // 2, end - sample_size)))
    byte_counts = Counter()
    for offset in offsets:
        byte_counts.update(data[offset:offset + sample_size])
    sampled_bytes = sum(byte_counts.values())
    # Shannon entropy in bits per byte, rounded to four decimal places for reporting.
    probabilities = (count / sampled_bytes for count in byte_counts.values())
    return {'bits_per_byte': round(-sum(prob * math.log2(prob) for prob in probabilities), 4),
            'bytes_sampled': sampled_bytes}


def signatures(data: Data, limit: int = MAX_SIGNATURE_HITS) -> Record:
    result = {}
    for name, magic in MAGICS.items():
        offsets, position = [], 0
        while len(offsets) < limit:
            position = data.find(magic, position)
            if position < 0:
                break
            offsets.append(position)
            position += len(magic)
        if offsets:
            result[name] = {'offsets': offsets, 'more': position >= 0 and data.find(magic, position) >= 0}
    return result


def inflate(data: Data, start: int, end: int, decoded_stream: BinaryIO, max_bytes: int) -> Record:
    """Check a single observed GZIP member, with explicit CRC/ISIZE reporting.

    This profile handles GZIP headers with FLG == 0 only. No repair is attempted.
    """
    result = {'status': 'invalid'}
    if end - start < GZIP_HEADER_SIZE + GZIP_TRAILER.size or data[start:start + GZIP_FLAGS_OFFSET] != MAGICS['gzip']:
        return dict(result, error='missing or incomplete gzip header')
    if data[start + GZIP_FLAGS_OFFSET] != 0:
        return {'status': 'unsupported', 'error': 'gzip optional header fields not implemented'}
    # Negative window bits select raw DEFLATE so we can report both trailer
    # checks independently even when one fails.
    decoder = zlib.decompressobj(-zlib.MAX_WBITS)
    computed_crc = decoded_size = 0
    trailer_offset = None
    try:
        for position in range(start + GZIP_HEADER_SIZE, end, CHUNK_BYTES):
            block = data[position:min(end, position + CHUNK_BYTES)]
            while block:
                # Ask for one extra byte to detect overflow at the exact limit.
                # A zero output limit would tell zlib to decompress without a cap.
                decoded_block = decoder.decompress(block, min(MIB, max_bytes - decoded_size + 1))
                decoded_size += len(decoded_block)
                if decoded_size > max_bytes:
                    return {'status': 'limit', 'error': 'decompression size limit exceeded'}
                computed_crc = zlib.crc32(decoded_block, computed_crc)
                decoded_stream.write(decoded_block)
                if decoder.eof:
                    # Bytes after DEFLATE in the final block belong to the trailer or later data.
                    trailer_offset = min(end, position + CHUNK_BYTES) - len(decoder.unused_data)
                    break
                # Drain input left over when the 1 MiB output cap was reached.
                block = decoder.unconsumed_tail
            if decoder.eof:
                break
    except zlib.error as exc:
        return dict(result, error=str(exc), decompressed_size=decoded_size)
    if trailer_offset is None or trailer_offset + GZIP_TRAILER.size > end:
        return dict(result, error='truncated deflate stream or gzip trailer', decompressed_size=decoded_size)
    stored_crc, stored_size = GZIP_TRAILER.unpack_from(data, trailer_offset)
    # TODO: Compare the OS CRC failure and 32-byte size mismatch with an independent copy.
    # ISIZE stores only the low 32 bits of the decoded length.
    result.update(decompressed_size=decoded_size, stored_isize=stored_size,
                  computed_crc32=f'{computed_crc:08x}', stored_crc32=f'{stored_crc:08x}',
                  crc_ok=computed_crc == stored_crc, isize_ok=(decoded_size & 0xffffffff) == stored_size,
                  trailing_bytes=end - trailer_offset - GZIP_TRAILER.size)
    if result['crc_ok'] and result['isize_ok'] and result['trailing_bytes'] == 0:
        result['status'] = 'valid'
    else:
        result['error'] = 'gzip CRC, ISIZE or trailing bytes mismatch'
    return result


def uimage(file: BinaryIO, size: int) -> Record | None:
    """Validate legacy U-Boot uImage header and payload CRC (not a signature)."""
    header = bytearray(file.read(UIMAGE_HEADER.size))
    if len(header) != UIMAGE_HEADER.size:
        return None
    (magic, header_crc, timestamp, payload_size, load_address, entry_address,
     payload_crc, os_id, architecture_id, image_type_id, compression_id,
     image_name) = UIMAGE_HEADER.unpack(header)
    if magic != MAGICS['uImage']:
        return None

    # U-Boot calculates the header CRC with the CRC field itself set to zero.
    struct.pack_into('>I', header, HEADER_CRC_OFFSET, 0)
    result = {
        'name': image_name.split(b'\0', 1)[0].decode('ascii', 'replace'),
        'timestamp_utc': datetime.fromtimestamp(timestamp, timezone.utc).isoformat(),
        'payload_size': payload_size,
        'load_address': f'0x{load_address:08x}',
        'entry_address': f'0x{entry_address:08x}',
        'os_id': os_id,
        'architecture_id': architecture_id,
        'image_type_id': image_type_id,
        'compression_id': compression_id,
        'header_crc_ok': zlib.crc32(header) == header_crc,
    }
    available_bytes = size - UIMAGE_HEADER.size
    if payload_size > available_bytes:
        return dict(result, payload_crc_ok=False, error='declared payload exceeds archive member')
    computed_crc, remaining = 0, payload_size
    while remaining:
        block = file.read(min(CHUNK_BYTES, remaining))
        if not block:
            return dict(result, payload_crc_ok=False, error='truncated payload')
        computed_crc = zlib.crc32(block, computed_crc)
        remaining -= len(block)
    return dict(result, payload_crc_ok=computed_crc == payload_crc,
                trailing_bytes=available_bytes - payload_size)


def inspect_tar(decoded_stream: BinaryIO, max_entries: int = MAX_TAR_ENTRIES, *, inventory: Inventory | None = None) -> Record:
    """Enumerate TAR metadata without unpacking paths, links or device nodes."""
    decoded_stream.seek(0)
    result = {'status': 'parsed', 'entries': 0, 'regular_files': 0, 'elf_files': 0,
              'uimages': [], 'extensions': {}}
    extension_counts = Counter()
    try:
        with tarfile.open(fileobj=decoded_stream, mode='r:') as tar:
            for member in tar:
                if result['entries'] >= max_entries:
                    result['status'] = 'entry_limit'
                    break
                result['entries'] += 1
                if not member.isfile():
                    if inventory:
                        inventory.add(member, member.offset)
                    continue
                result['regular_files'] += 1
                extension_counts[Path(member.name).suffix.lower() or '(none)'] += 1
                member_stream = tar.extractfile(member)
                if member_stream is None:
                    continue
                with member_stream:
                    preview = member_stream.read(CHUNK_BYTES)
                    if inventory:
                        elf_data = None
                        if preview.startswith(MAGICS['ELF']) and member.size <= MAX_ELF_BYTES:
                            elf_data = preview + member_stream.read(member.size - len(preview))
                        inventory.add(member, member.offset, preview, elf_data)
                    magic = preview[:len(MAGICS['ELF'])]
                    if magic == MAGICS['ELF']:
                        result['elf_files'] += 1
                    elif magic == MAGICS['uImage']:
                        # Rewind so the header CRC includes the magic we just read.
                        member_stream.seek(0)
                        image = uimage(member_stream, member.size)
                        if image is not None:
                            result['uimages'].append(dict(image, member=member.name))
    except (tarfile.TarError, OSError, ValueError, EOFError) as exc:
        result.update(status='invalid_or_not_tar', error=str(exc))
    result['extensions'] = dict(extension_counts.most_common(TOP_EXTENSIONS))
    return result


def inspect_damaged_tar(decoded: BinaryIO, inventory: Inventory | None = None) -> Record:
    """Locate alignment changes without exporting or trusting damaged TAR data."""
    block_size = tarfile.BLOCKSIZE
    magic_offset = 257  # POSIX TAR magic starts at byte 257 of each header.
    alignments = Counter()
    gaps = []
    padding_anomalies = []
    gzip_failures = []
    gzip_checked = 0
    previous = None
    # Bound total nested inflation even if many members are highly compressed.
    budget = MAX_DECOMPRESSED_BYTES
    decoded.flush()
    with mmap.mmap(decoded.fileno(), 0, access=mmap.ACCESS_READ) as archive:
        result = {'decoded_sha256': hashlib.sha256(archive).hexdigest(),
                  'alignment_counts': alignments, 'discontinuities': gaps,
                  'nonzero_padding': padding_anomalies, 'nested_gzip_failures': gzip_failures}
        # Search bytewise because one corrupted length can shift all later headers.
        for index, match in enumerate(re.finditer(b'ustar', archive)):
            if index >= MAX_TAR_ENTRIES:
                result['scan_limit_reached'] = True
                break
            offset = match.start() - magic_offset
            if offset < 0:
                continue
            try:
                member = tarfile.TarInfo.frombuf(archive[offset:offset + block_size], 'utf8', 'replace')
            except (tarfile.HeaderError, ValueError):
                continue
            start = offset + block_size
            end = start + member.size
            if member.size < 0 or end > len(archive):
                continue
            # Padding is relative to each header, even after alignment changes.
            padded_end = end + (-member.size % block_size)
            if inventory:
                preview = archive[start:min(end, start + CHUNK_BYTES)]
                elf_data = None
                if member.isfile() and preview.startswith(MAGICS['ELF']) and member.size <= MAX_ELF_BYTES:
                    elf_data = archive[start:end]
                inventory.add(member, offset, preview, elf_data)
            alignments[offset % block_size] += 1
            if previous and previous['expected_next'] != offset:
                delta = offset - previous['expected_next']
                gaps.append(dict(previous, next_name=member.name, next_offset=offset,
                                 gap_bytes=delta, shift_mod_512=delta % block_size))
            previous = {'name': member.name, 'offset': offset, 'expected_next': padded_end,
                        'content_end': end}
            if any(archive[end:padded_end]):
                padding_anomalies.append(member.name)
            if not member.isfile() or archive[start:min(end, start + 3)] != MAGICS['gzip']:
                continue
            gzip_checked += 1
            try:
                decoder = zlib.decompressobj(zlib.MAX_WBITS + 16)  # Validate the GZIP wrapper too.
                for chunk in chunks(archive, start, end):
                    while chunk and budget >= 0:
                        budget -= len(decoder.decompress(chunk, min(MIB, budget + 1)))
                        chunk = decoder.unconsumed_tail
                    if budget < 0:
                        result['nested_limit_reached'] = True
                        break
                if budget < 0:
                    break
                if not decoder.eof or decoder.unused_data:
                    gzip_failures.append({'name': member.name, 'error': 'incomplete or trailing data'})
            except zlib.error as error:
                gzip_failures.append({'name': member.name, 'error': str(error)})
        # Localize each alignment change to the member it follows and sample the
        # surplus bytes at that member's declared end. This records the net shift;
        # it does not establish how the surplus bytes arose or recover the original.
        result['surplus_regions'] = [
            {'after_member': gap['name'], 'before_member': gap['next_name'],
             'declared_content_end': gap['content_end'], 'net_shift_mod_512': gap['shift_mod_512'],
             'gap_bytes': gap['gap_bytes'],
             'surplus_sample_hex': archive[gap['content_end']:gap['content_end'] + 32].hex()}
            for gap in gaps if gap['shift_mod_512']]
    result.update(candidate_headers=sum(alignments.values()), nested_gzip_checked=gzip_checked)
    return result


def analyze_component(data: Data, row: Record, decoded: BinaryIO, max_bytes: int, folder: Path,
                      startup: StartupAnalyzer, elf: ElfAnalyzer, update: UpdateAnalyzer,
                      carplay: CarPlayAnalyzer, hmi: HmiPluginAnalyzer,
                      rootfs: RootfsAnalyzer, initflow: InitFlowAnalyzer,
                      creds: CredentialsAnalyzer) -> Record:
    # Share the recovered ELF bytes with the ELF, update, CarPlay and HMI observers.
    def elf_observer(entry: Record, elf_data: bytes) -> None:
        elf.observe(entry, elf_data)
        update.observe(entry, elf_data)
        carplay.observe(entry, elf_data)
        hmi.observe(entry, elf_data)

    start = row['offset']
    end = start + row['stored_size']
    prefix = analyze_prefix(data, row)
    component = dict(row, hashes=hashes(data, start, end),
                     entropy_sample=entropy(data, start, end), kind='opaque',
                     prefix_length_12_hex=data[start:start + PREFIX_SIZE].hex(), prefix=prefix)
    if row['name'] == 'Boot':
        environment = scan_boot_environment(data[start:end], start)
        if environment is not None:
            component['boot_environment'] = environment
    if not prefix['matches_sample_layout']:
        return component
    payload_start = prefix['payload_offset']
    if prefix['gzip_magic_present']:
        component['kind'] = 'gzip'
        component['gzip'] = inflate(data, payload_start, end, decoded, max_bytes)
        valid = component['gzip']['status'] == 'valid'
        integrity = 'gzip_valid' if valid else 'unverified'
        path = folder / f"{row['index']:02d}_{integrity}_inventory.jsonl"
        if valid:
            with Inventory(path, row['name'], integrity, startup.observe, elf_observer) as inventory:
                component['tar'] = inspect_tar(decoded, inventory=inventory)
            if row['name'] == 'Kernel':
                carplay.scan_kernel_tar(decoded)
        elif (row['name'] == 'Operating System' and 'crc_ok' in component['gzip']
              and component['gzip']['decompressed_size']):
            # Only inspect streams that reached a trailer. Never treat these as verified exports.
            with Inventory(path, row['name'], integrity, startup.observe, elf_observer) as inventory:
                component['unverified_tar_scan'] = inspect_damaged_tar(decoded, inventory)
        else:
            return component
        if row['name'] == 'Operating System':
            # Map the rootfs, boot/init flow and account posture from the decoded tar.
            rootfs.scan_os_tar(decoded)
            initflow.scan_os_tar(decoded)
            creds.scan_os_tar(decoded)
        component['inventory'] = {'file': path.name, 'entries': inventory.count}
    return component


def export_component(data: Data, component: Record, decoded: BinaryIO, folder: Path) -> str:
    """Only export decoded bytes after successful GZIP validation."""
    gzip_valid = component.get('gzip', {}).get('status') == 'valid'
    stem = f"{component['index']:02d}_{component['name'].replace(' ', '_')}"
    # Retain metadata-bearing originals even when their payload can be decoded.
    if not gzip_valid or component['prefix']['candidate_count']:
        original = stem + '.bin'
        with (folder / original).open('xb') as destination:
            start = component['offset']
            for block in chunks(data, start, start + component['stored_size']):
                destination.write(block)
        if not gzip_valid:
            return original
        component['original_file'] = original
    suffix = '.tar' if component['tar']['status'] == 'parsed' else '.raw'
    name = stem + suffix
    decoded.seek(0)
    with (folder / name).open('xb') as destination:
        shutil.copyfileobj(decoded, destination, length=CHUNK_BYTES)
    return name


def inspect(data: Data, filename: str, max_bytes: int, run_dir: Path) -> Record:
    analysis_dir = run_dir / 'analysis'
    inventory_dir = analysis_dir / 'inventories'
    extract_dir = run_dir / 'extracted'
    inventory_dir.mkdir(parents=True)
    extract_dir.mkdir()
    report = {'tool_version': VERSION, 'filename': filename, 'size': len(data),
              'hashes': hashes(data, 0, len(data)), 'entropy_sample': entropy(data, 0, len(data)),
              'signature_hits_unverified': signatures(data), 'profile': 'unknown',
              'components': [], 'warnings': [
                  'Magic matches are candidates, not proof of file format.',
                  'CRC and hashes do not authenticate firmware or establish safe installation.',
                  'High entropy does not distinguish compression from encryption.',
                  'TAR enumeration is not a full archive-integrity check.']}
    profile, error = parse_profile(data)
    if profile is None:
        report['warnings'].append('CY13 profile not recognized: ' + error)
        return report
    report['profile'] = 'lexus-cy13-observed-v1'
    report['model'] = profile['model']
    report['version'] = profile['version']
    if 'version_bcd' in profile:
        report['version_bcd'] = profile['version_bcd']
    report['layout'] = {'metadata_offset': profile['metadata_offset'], 'table_offset': profile['table_offset'],
                        'payload_offset': profile['payload_offset'], 'row_count': len(COMPONENT_NAMES),
                        'validated_contiguous_ranges': True}
    startup = StartupAnalyzer()
    elf = ElfAnalyzer()
    update = UpdateAnalyzer()
    carplay = CarPlayAnalyzer()
    hmi = HmiPluginAnalyzer()
    rootfs = RootfsAnalyzer()
    initflow = InitFlowAnalyzer()
    creds = CredentialsAnalyzer()
    for row in profile['components']:
        # Keep small outputs in memory and spill larger ones to disk until validated.
        with tempfile.SpooledTemporaryFile(max_size=CHUNK_BYTES) as decoded:
            component = analyze_component(data, row, decoded, max_bytes, inventory_dir, startup, elf, update, carplay, hmi, rootfs, initflow, creds)
            component['extracted_file'] = export_component(data, component, decoded, extract_dir)
            if row['name'] == 'GUI' and component.get('tar', {}).get('status') == 'parsed':
                mra = analyze_mra(decoded, analysis_dir / 'mra')
                component['mra'] = mra
                report['warnings'].extend(f"GUI: {item['archive']}: {item['error']}" for item in mra['errors'])
        # Keep links relative to report.json so the whole run can be moved.
        for key in ('extracted_file', 'original_file'):
            if key in component:
                component[key] = Path(os.path.relpath(extract_dir / component[key], analysis_dir)).as_posix()
        if 'inventory' in component:
            inventory = component['inventory']
            inventory['file'] = (inventory_dir / inventory['file']).relative_to(analysis_dir).as_posix()
        if not component['prefix']['matches_sample_layout']:
            report['warnings'].append(f"{component['name']}: unexpected prefix layout; saved original bytes")
        gzip_info = component.get('gzip')
        if gzip_info and gzip_info['status'] != 'valid':
            report['warnings'].append(
                f"{component['name']}: {gzip_info['status']} gzip; saved original bytes")
        report['components'].append(component)
    startup.write(analysis_dir)
    elf.write(analysis_dir)
    update.write(analysis_dir)
    report['reprogramming'] = {'confidence': 'candidate', 'file': 'reprogramming.json',
                               'binaries': sorted(update.findings)}
    bootsig = analyze_bootsig(data, report['components'])
    if bootsig is not None:
        report['bootsig'] = bootsig
    carplay.write(analysis_dir)
    report['carplay'] = carplay.verdict()
    hmi.write(analysis_dir)
    report['hmi_plugin'] = hmi.verdict()
    rootfs.write(analysis_dir)
    report['rootfs'] = rootfs.verdict()
    initflow.write(analysis_dir)
    report['boot_init'] = initflow.verdict()
    creds.write(analysis_dir)
    report['accounts_auth'] = creds.verdict()
    boot_env = next((component.get('boot_environment') for component in report['components']
                     if component.get('boot_environment')), None)
    if boot_env:
        boot_paths = analyze_boot_paths(boot_env['pairs'])
        (analysis_dir / 'boot_paths.json').write_text(json.dumps(boot_paths, indent=2) + '\n', encoding='utf-8')
        report['boot_paths'] = boot_paths['verdict']
    return report


def summary(report: Record) -> str:
    lines = []
    lines.append(f"File: {report['filename']} ({report['size']:,} bytes)")
    lines.append(f"SHA-256: {report['hashes']['sha256']}")
    lines.append(f"CRC32: {report['hashes']['crc32']} | Profile: {report['profile']}")
    if 'model' in report:
        lines.append(f"Model: {report['model'] or '(empty)'}  Version: {report.get('version', '-')}")
        lines.append(f"{'Component':<20} {'Version':<12} {'Offset':>12} {'Bytes':>12} {'GZIP':>12}")
        for component in report['components']:
            gzip_status = component.get('gzip', {}).get('status', '-')
            lines.append(
                f"{component['name']:<20} {component['version']:<12} "
                f"0x{component['offset']:010x} {component['stored_size']:12,} {gzip_status:>12}")
            for image in component.get('tar', {}).get('uimages', []):
                lines.append(
                    f"  uImage: {image['name']} | header CRC: {image['header_crc_ok']} "
                    f"| data CRC: {image['payload_crc_ok']}")
    else:
        for name, hits in report['signature_hits_unverified'].items():
            offsets = ', '.join(hex(offset) for offset in hits['offsets'])
            lines.append(f"  {name}: {offsets}" + (' ...' if hits['more'] else ''))
    for component in report['components']:
        if 'mra' in component:
            mra = component['mra']
            lines.append(f"GUI: {mra['exported']} resources from {mra['archives']} MRA archives")
        if 'boot_environment' in component:
            lines.append(f"Boot: {component['boot_environment']['count']} U-Boot environment entries (candidate)")
    reprogramming = report.get('reprogramming', {}).get('binaries', [])
    if reprogramming:
        lines.append(f"Reprogramming: update indicators in {len(reprogramming)} binaries (candidate)")
    verdict = report.get('carplay')
    if verdict:
        lines.append("CarPlay: USB-host={usb_host_capable} iPod={ipod_support} iAP2={iap2} "
                     "CarPlay={carplay} AirPlay={airplay} (candidate)".format(**verdict))
    hmi_v = report.get('hmi_plugin')
    if hmi_v:
        lines.append("HMI plugin: dynload={dynamic_loading_present}(hmi={dynamic_loading_in_hmi}) "
                     "plugin-vocab={plugin_vocab_present}(hmi={plugin_vocab_in_hmi}) "
                     "launcher={app_launcher_present} removable={removable_media_load_candidate} "
                     "script={script_engine_present} (candidate)".format(**hmi_v))
    rootfs_v = report.get('rootfs')
    if rootfs_v:
        lines.append("Rootfs: {total_entries} entries, setuid={setuid_count} setgid={setgid_count} "
                     "world-writable={world_writable_count} devnodes={device_node_count} "
                     "busybox={busybox_based} (observed)".format(**rootfs_v))
    boot_v = report.get('boot_init')
    if boot_v:
        lines.append("Boot/init: {init_system}, default runlevel {default_runlevel}; "
                     "sshd-autostart={sshd_autostart} serial-getty-conditional={serial_getty_conditional} "
                     "vga-getty={vga_getty_active} single-user-password={single_user_requires_password}"
                     .format(**boot_v))
    auth_v = report.get('accounts_auth')
    if auth_v:
        lines.append("Accounts: uid0={uid0_accounts} settable-hash={accounts_with_settable_hash} "
                     "empty={empty_password_accounts}; sshd root={sshd_permit_root_login} "
                     "passwd-auth={sshd_password_auth} empty-ok={sshd_permit_empty_passwords} "
                     "authkeys={authorized_keys_present} (observed)".format(**auth_v))
    bp = report.get('boot_paths')
    if bp:
        lines.append("Boot paths: primary console {primary_console}@{baudrate} "
                     "serial-login={serial_login_reachable} bootdelay={bootdelay} "
                     "single-user-pw={single_user_requires_password} nfs-root={nfs_root_present} "
                     "(candidate)".format(**bp))
    bootsig = report.get('bootsig')
    if bootsig:
        lines.append(f"BootSig: {len(bootsig['records'])} [length+MD5] records (candidate manifest, not an RSA signature)")
        for record in bootsig['records']:
            source = record['source'] or 'source not found in this sample'
            lines.append(f"  len {record['length']:,} md5 {record['md5']} -> {source}")
    for warning in report['warnings']:
        lines.append('NOTE: ' + warning)
    return '\n'.join(lines) + '\n'


def discover_inputs(source: Path, firmware: Path | None) -> list[Path]:
    if firmware is not None:
        return [firmware]
    return sorted(path for path in source.glob('*')
                  if path.is_file() and path.suffix.lower() == '.kwi')


def write_reports(folder: Path, report: Record) -> None:
    with (folder / 'report.json').open('x', encoding='utf-8') as destination:
        json.dump(report, destination, indent=2, ensure_ascii=False)
        destination.write('\n')
    prefixes = {component['name']: dict(component['prefix'], offset=component['offset'],
                                        raw_hex=component['prefix_length_12_hex'])
                for component in report['components']}
    (folder / 'component_prefixes.json').write_text(
        json.dumps(prefixes, indent=2) + '\n', encoding='utf-8')
    boot = next((component for component in report['components'] if component['name'] == 'Boot'), None)
    if boot and 'boot_environment' in boot:
        (folder / 'boot_environment.json').write_text(
            json.dumps(boot['boot_environment'], indent=2) + '\n', encoding='utf-8')
    if 'bootsig' in report:
        (folder / 'bootsig.json').write_text(
            json.dumps(report['bootsig'], indent=2) + '\n', encoding='utf-8')
    text = summary(report)
    (folder / 'summary.txt').write_text(text, encoding='utf-8')
    print(text, end='')


def process_firmware(path: Path, output: Path) -> None:
    if not path.is_file() or path.stat().st_size == 0:
        raise ValueError('input must be a non-empty regular file')
    run_timestamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ')
    folder = output / f'{path.stem}_{run_timestamp}'
    folder.mkdir(parents=True)
    print(f'Output: {folder}')
    # A zero-length mapping spans the whole firmware without copying it into a bytes object.
    with path.open('rb') as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as data:
        report = inspect(data, path.name, MAX_DECOMPRESSED_BYTES, folder)
        payload_end = report.get('layout', {}).get('payload_offset', PAYLOAD_OFFSET)
        mapping = header_map(data[:payload_end], report['profile'] != 'unknown')
    analysis_dir = folder / 'analysis'
    (analysis_dir / 'header_map.txt').write_text(mapping, encoding='utf-8')
    write_reports(analysis_dir, report)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    project_root = Path(__file__).resolve().parents[1]
    parser.add_argument('firmware', nargs='?', type=Path, help='optional KWI file')
    firmware = parser.parse_args(argv).firmware
    source = project_root / 'kwi_source'
    firmware_paths = discover_inputs(source, firmware)
    if not firmware_paths:
        parser.error(f'no KWI files found in {source}')

    output = project_root / 'kwi_output'
    exit_code = 0
    for path in firmware_paths:
        try:
            process_firmware(path, output)
        except (OSError, ValueError, OverflowError) as exc:
            print(f'error: {path}: {exc}', file=sys.stderr)
            exit_code = 1
    return exit_code


if __name__ == '__main__':
    sys.exit(main())
