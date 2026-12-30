#!/usr/bin/env python3
"""Read-only Lexus CY13 KWI inspector. Python 3.10+, standard library only.

The CY13 profile is inferred from one firmware sample, not a published KWI
specification. Unknown variants get a generic scan, not guessed components.
Run without arguments for all KWI files in kwi_source, or supply one file.
Each run writes report.json, summary.txt and components under kwi_output.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import math
import mmap
from pathlib import Path
import re
import shutil
import struct
import sys
import tarfile
import tempfile
from typing import Any, BinaryIO, Iterator
import zlib

VERSION = '0.1.0'
# Byte offsets in the observed CY13 sample. The header uses big-endian
# words (marker, file length, model length), but table rows are little-endian.
KWI_HEADER = struct.Struct('>III')
MAX_MODEL_BYTES = 32  # Profile acceptance limit, not a known format maximum.
TABLE_OFFSET = 0x15F5
METADATA_OFFSET = 0x10AC
PAYLOAD_OFFSET = 0x16E5
# Each descriptor starts with a 32-byte name. Its version starts at byte 48.
METADATA_STRIDE = 92  # Distance between consecutive component descriptors.
FIELD_SIZE = 32
VERSION_OFFSET = 48
TABLE_ROW = struct.Struct('<II')  # Stored length and offset relative to PAYLOAD_OFFSET.
# The marker points one 32-bit word before the table. Its purpose is unknown.
EXPECTED_MARKER = TABLE_OFFSET - 4
# GZIP starts after this opaque prefix. Stored hashes include the prefix.
PREFIX_SIZE = 12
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

COMPONENT_NAMES = ('SH Base', 'Middle ware', 'Operating System', 'Kernel', 'Device Driver',
                   'Navigation', 'Bluetooth', 'Audio', 'GUI', 'Voice Recognition', 'Boot', 'BootSig')
# Byte patterns identify candidates only. Embedded data can match by chance.
MAGICS = {'gzip': b'\x1f\x8b\x08', 'ELF': b'\x7fELF', 'uImage': b'\x27\x05\x19\x56',
          'squashfs (LE)': b'hsqs', 'squashfs (BE)': b'sqsh', 'ZIP': b'PK\x03\x04',
          'XZ': b'\xfd7zXZ\x00', 'TAR marker': b'ustar\x00'}


Data = bytes | mmap.mmap
Record = dict[str, Any]


def ascii_field(data: bytes) -> str:
    return data.split(b'\0', 1)[0].decode('ascii').strip()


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


def parse_profile(data: Data) -> tuple[Record, None] | tuple[None, str]:
    """Strictly match the observed layout; reject truncation or changed names."""
    if len(data) < PAYLOAD_OFFSET:
        return None, 'too short for CY13 header'
    marker, declared_size, model_length = KWI_HEADER.unpack_from(data)
    if (marker != EXPECTED_MARKER or declared_size != len(data)
            or not 1 <= model_length <= MAX_MODEL_BYTES):
        return None, 'header fields do not match observed CY13 layout'
    try:
        model = ascii_field(data[KWI_HEADER.size:KWI_HEADER.size + model_length])
        if not re.fullmatch(r'[A-Za-z0-9._-]+', model):
            raise ValueError('invalid model identifier')
        rows, expected_offset = [], 0
        for index, expected_name in enumerate(COMPONENT_NAMES):
            descriptor_start = METADATA_OFFSET + index * METADATA_STRIDE
            component_name = ascii_field(data[descriptor_start:descriptor_start + FIELD_SIZE])
            version_start = descriptor_start + VERSION_OFFSET
            version = ascii_field(data[version_start:version_start + FIELD_SIZE])
            stored_size, relative_offset = TABLE_ROW.unpack_from(data, TABLE_OFFSET + index * TABLE_ROW.size)
            # Require contiguous ranges so a different layout cannot silently shift exports.
            absolute_offset = PAYLOAD_OFFSET + relative_offset
            if (component_name != expected_name or stored_size < PREFIX_SIZE
                    or relative_offset != expected_offset or absolute_offset + stored_size > len(data)):
                return None, f'component {index}: unexpected name, range, gap or overlap'
            if not re.fullmatch(r'[A-Za-z0-9._-]+', version):
                return None, f'component {index}: unexpected version field'
            rows.append({'index': index, 'name': component_name, 'version': version,
                         'offset': absolute_offset, 'relative_offset': relative_offset, 'stored_size': stored_size})
            expected_offset += stored_size
        if PAYLOAD_OFFSET + expected_offset != len(data):
            return None, 'components do not cover the observed payload region'
    except (UnicodeError, ValueError, struct.error) as exc:
        return None, str(exc)
    return {'model': model, 'components': rows}, None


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


def inspect_tar(decoded_stream: BinaryIO, max_entries: int = MAX_TAR_ENTRIES) -> Record:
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
                    continue
                result['regular_files'] += 1
                extension_counts[Path(member.name).suffix.lower() or '(none)'] += 1
                member_stream = tar.extractfile(member)
                if member_stream is None:
                    continue
                with member_stream:
                    magic = member_stream.read(len(MAGICS['ELF']))  # ELF and uImage both use four bytes.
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


def analyze_component(data: Data, row: Record, decoded: BinaryIO, max_bytes: int) -> Record:
    start = row['offset']
    end = start + row['stored_size']
    payload_start = start + PREFIX_SIZE
    component = dict(row, hashes=hashes(data, start, end),
                     entropy_sample=entropy(data, start, end), kind='opaque',
                     prefix_length_12_hex=data[start:payload_start].hex())
    if data[payload_start:payload_start + len(MAGICS['gzip'])] == MAGICS['gzip']:
        component['kind'] = 'gzip'
        component['gzip'] = inflate(data, payload_start, end, decoded, max_bytes)
        if component['gzip']['status'] == 'valid':
            component['tar'] = inspect_tar(decoded)
    return component


def export_component(data: Data, component: Record, decoded: BinaryIO, folder: Path) -> str:
    """Only export decoded bytes after successful GZIP validation."""
    gzip_valid = component.get('gzip', {}).get('status') == 'valid'
    suffix = '.bin'
    if gzip_valid:
        suffix = '.tar' if component['tar']['status'] == 'parsed' else '.raw'
    name = f"{component['index']:02d}_{component['name'].replace(' ', '_')}{suffix}"
    with (folder / name).open('xb') as destination:
        if gzip_valid:
            decoded.seek(0)
            shutil.copyfileobj(decoded, destination, length=CHUNK_BYTES)
        else:
            # Keep the entire stored component when decoding fails, even if
            # DEFLATE produced bytes before the integrity check failed.
            start = component['offset']
            for block in chunks(data, start, start + component['stored_size']):
                destination.write(block)
    return name


def inspect(data: Data, filename: str, max_bytes: int, extract_dir: Path) -> Record:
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
    report['layout'] = {'metadata_offset': METADATA_OFFSET, 'table_offset': TABLE_OFFSET, 'payload_offset': PAYLOAD_OFFSET,
                        'row_count': len(COMPONENT_NAMES), 'validated_contiguous_ranges': True}
    for row in profile['components']:
        # Keep small outputs in memory and spill larger ones to disk until validated.
        with tempfile.SpooledTemporaryFile(max_size=CHUNK_BYTES) as decoded:
            component = analyze_component(data, row, decoded, max_bytes)
            component['extracted_file'] = export_component(data, component, decoded, extract_dir)
        gzip_info = component.get('gzip')
        if gzip_info and gzip_info['status'] != 'valid':
            report['warnings'].append(
                f"{component['name']}: {gzip_info['status']} gzip; saved original bytes")
        report['components'].append(component)
    return report


def summary(report: Record) -> str:
    lines = []
    lines.append(f"File: {report['filename']} ({report['size']:,} bytes)")
    lines.append(f"SHA-256: {report['hashes']['sha256']}")
    lines.append(f"CRC32: {report['hashes']['crc32']} | Profile: {report['profile']}")
    if 'model' in report:
        lines.append(f"Model: {report['model']}")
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
    write_reports(folder, report)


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
