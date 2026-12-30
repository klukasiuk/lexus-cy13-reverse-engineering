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
from typing import Any, BinaryIO, Iterator
import zlib

if __package__:
    from .filesystem_analyzer import Inventory
    from .startup_analyzer import StartupAnalyzer
    from .mra_analyzer import analyze_mra
    from .elf_analyzer import ElfAnalyzer, MAX_ELF_BYTES
    from .update_analyzer import UpdateAnalyzer
    from .boot_analyzer import scan_boot_environment
else:
    from filesystem_analyzer import Inventory
    from startup_analyzer import StartupAnalyzer
    from mra_analyzer import analyze_mra
    from elf_analyzer import ElfAnalyzer, MAX_ELF_BYTES
    from update_analyzer import UpdateAnalyzer
    from boot_analyzer import scan_boot_environment

VERSION = '0.1.0'
# Byte offsets in the observed CY13 sample. The header uses big-endian
# words (marker, file length, model length), but table rows are little-endian.
KWI_HEADER = struct.Struct('>III')
MAX_MODEL_BYTES = 32  # Profile acceptance limit, not a known format maximum.
TABLE_OFFSET = 0x15F5
# The observed big-endian index contains a count and 12 absolute offsets.
INDEX_OFFSET = 0x106D
METADATA_OFFSET = 0x10A1
WORD_SIZE = 4  # Header integers occupy four bytes, even at unaligned addresses.
PAYLOAD_OFFSET = 0x16E5
# Both strings follow a big-endian length word within each descriptor.
METADATA_STRIDE = 92  # Distance between consecutive component descriptors.
FIELD_SIZE = 32
NAME_OFFSET = 12
VERSION_OFFSET = 60
TABLE_ROW = struct.Struct('<II')  # Stored length and offset relative to PAYLOAD_OFFSET.
# The marker points one 32-bit word before the table. Its purpose is unknown.
# TODO: Determine why the first word points to 0x15F1, four bytes before the table.
EXPECTED_MARKER = TABLE_OFFSET - 4
# Candidate little-endian fields inferred from one sample. The count and
# record width must explain the entire gap before the declared payload.
# TODO: Verify whether the prefix record count occupies one or two bytes.
# TODO: Identify the apparent 16-bit field at prefix offset +0x02.
COMPONENT_PREFIX = struct.Struct('<HHII')
PREFIX_SIZE = COMPONENT_PREFIX.size
# TODO: Identify the third 32-bit word in each segment record.
SEGMENT_RECORD = struct.Struct('<III')  # Component-relative start, size, unknown word.
# TODO: Determine how the 19 middleware paths relate to the four TAR entries.
PATH_RECORD_SIZE = 256  # Leading byte followed by a zero-filled path field.
RECORD_COUNTS = {'SH Base': 1, 'Middle ware': 19, 'Boot': 3, 'BootSig': 2}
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
            # TODO: Verify descriptor field widths and byte order against another version.
            descriptor_start = METADATA_OFFSET + index * METADATA_STRIDE
            name_start = descriptor_start + NAME_OFFSET
            component_name = ascii_field(data[name_start:name_start + FIELD_SIZE])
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


def header_fields(header: bytes) -> Iterator[tuple[int, int, str, str, str]]:
    """Yield absolute offset, width, encoding, confidence and label for the observed profile."""
    def candidate(offset: int, expected: int) -> str:
        # A match supports the interpretation only for this sample.
        observed = int.from_bytes(header[offset:offset + WORD_SIZE], 'big')
        return 'inferred' if observed == expected else 'unknown'

    for offset, label in ((0, 'marker'), (4, 'file size'), (8, 'model byte count')):
        yield offset, WORD_SIZE, 'big', 'unknown' if offset == 0 else 'confirmed', label
    model_length = KWI_HEADER.unpack_from(header)[2]
    yield KWI_HEADER.size, model_length, 'text', 'confirmed', 'model'
    model_end = KWI_HEADER.size + model_length

    # These positions have only been observed with a 13-byte model ID.
    # TODO: Identify the roles of LDA and TEST across firmware samples.
    if model_end == 0x19:
        # The count/offset pair resembles the later descriptor index.
        yield 0x19, WORD_SIZE, 'candidate', candidate(0x19, 1), 'possible block count'
        yield 0x1D, WORD_SIZE, 'candidate', candidate(0x1D, 0x21), 'possible block offset'
        for offset in (0x21, 0x25):
            yield offset, WORD_SIZE, 'candidate', 'unknown', 'unknown word'
        yield 0x29, WORD_SIZE, 'candidate', candidate(0x29, FIELD_SIZE), 'possible string width'
        yield 0x2D, FIELD_SIZE, 'text', 'unknown', 'unknown identifier'
        # TODO: Determine what 0x4041 at offset 0x59 represents.
        for offset in range(0x4D, 0x69, WORD_SIZE):
            yield offset, WORD_SIZE, 'candidate', 'unknown', 'unknown word'
        text_size = INDEX_OFFSET - 0x6D
        yield 0x69, WORD_SIZE, 'candidate', candidate(0x69, text_size), 'possible following field size'
        yield 0x6D, text_size, 'text', 'unknown', 'unknown text region'
    else:
        yield model_end, INDEX_OFFSET - model_end, 'raw', 'unknown', 'unknown pre-index region'

    yield INDEX_OFFSET, WORD_SIZE, 'candidate', candidate(INDEX_OFFSET, len(COMPONENT_NAMES)), 'descriptor count'
    for index in range(len(COMPONENT_NAMES)):
        pointer = INDEX_OFFSET + WORD_SIZE * (index + 1)
        expected = METADATA_OFFSET + index * METADATA_STRIDE
        yield pointer, WORD_SIZE, 'candidate', candidate(pointer, expected), f'descriptor {index} offset (expected 0x{expected:04X})'

    # Keep unassigned words visible even when all twelve records contain zeros.
    for index, name in enumerate(COMPONENT_NAMES):
        base = METADATA_OFFSET + index * METADATA_STRIDE
        relative = 0
        while relative < METADATA_STRIDE:
            label = f'{name} +0x{relative:02X}'
            if relative in (NAME_OFFSET, VERSION_OFFSET):
                field = 'name' if relative == NAME_OFFSET else 'version'
                yield base + relative, FIELD_SIZE, 'text', 'confirmed', f'{label} {field}'
                relative += FIELD_SIZE
            else:
                is_width = relative + WORD_SIZE in (NAME_OFFSET, VERSION_OFFSET)
                field = 'possible string width' if is_width else 'unknown word'
                confidence = candidate(base + relative, FIELD_SIZE) if is_width else 'unknown'
                yield base + relative, WORD_SIZE, 'candidate', confidence, f'{label} {field}'
                relative += WORD_SIZE

    # TODO: Determine the purpose of the 256 bytes of 0xF0 before the marker target.
    records_end = METADATA_OFFSET + len(COMPONENT_NAMES) * METADATA_STRIDE
    yield records_end, EXPECTED_MARKER - records_end, 'raw', 'unknown', 'unknown pre-table region'
    yield EXPECTED_MARKER, WORD_SIZE, 'raw', 'unknown', 'unknown marker target'
    for index, name in enumerate(COMPONENT_NAMES):
        offset = TABLE_OFFSET + index * TABLE_ROW.size
        yield offset, WORD_SIZE, 'little', 'confirmed', f'{name} stored bytes'
        yield offset + WORD_SIZE, WORD_SIZE, 'little', 'confirmed', f'{name} relative offset'
    # TODO: Determine whether the 144 zero bytes after the table are padding or unused entries.
    table_end = TABLE_OFFSET + len(COMPONENT_NAMES) * TABLE_ROW.size
    yield table_end, PAYLOAD_OFFSET - table_end, 'raw', 'unknown', 'unknown post-table region'


def header_map(header: bytes, recognized: bool) -> str:
    """Map each byte once. Preserve unusual values without assuming padding."""
    if not recognized:
        return 'Unknown profile. Header boundary unknown. No CY13 offsets applied.\n'
    lines = [
        f'CY13 header | {len(header)} bytes | inclusive offsets',
        'BE? = candidate big-endian interpretation. Repeated bytes may be padding.',
        'Range | Bytes | Confidence | Field | Value | Raw hex',
    ]
    cursor = 0
    for offset, width, kind, confidence, label in header_fields(header):
        end = offset + width
        if offset != cursor or width <= 0 or end > len(header):
            raise ValueError(f'non-contiguous header map at {cursor:#x}')
        raw = header[offset:end]
        if kind == 'text':
            value = repr(raw.rstrip(b'\0'))
        elif kind == 'raw':
            value = 'unknown'
        else:
            order = 'little' if kind == 'little' else 'big'
            encoding = {'little': 'LE', 'big': 'BE', 'candidate': 'BE?'}[kind]
            number = int.from_bytes(raw, order)
            value = f'{encoding} {number} (0x{number:X})'
        # Compress only the repeated suffix so the exact bytes remain recoverable.
        prefix = raw.rstrip(raw[-1:])
        repeated = width - len(prefix)
        hex_bytes = raw.hex(' ')
        if repeated > WORD_SIZE:
            hex_bytes = f'{prefix.hex(" ")} [{raw[-1]:02x} x {repeated}]'.strip()
        lines.append(f'{offset:04X}-{end-1:04X} | {width} | {confidence} | {label} | {value} | {hex_bytes}')
        cursor = end
    if cursor != PAYLOAD_OFFSET:
        raise ValueError('header map does not reach the payload')
    return '\n'.join(lines) + '\n'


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


def analyze_prefix(data: Data, row: Record) -> Record:
    """Check sample-specific record geometry before using any inferred offset."""
    start = row['offset']
    count, unknown, kind, size = COMPONENT_PREFIX.unpack_from(data, start)
    name = row['name']
    width = PATH_RECORD_SIZE if name == 'Middle ware' else SEGMENT_RECORD.size
    relative_start = PREFIX_SIZE + count * width
    result = {
        'confidence': {'candidate_count': 'unknown', 'unknown_u16': 'unknown',
                       'candidate_kind': 'unknown', 'candidate_payload_size': 'unknown'},
        'candidate_count': count, 'unknown_u16': unknown, 'candidate_kind': kind,
        'candidate_payload_size': size, 'record_width': width if count else None,
        'size_matches': relative_start + size == row['stored_size'],
        'matches_sample_layout': False, 'records': [],
    }
    # Avoid interpreting new variants with record formats observed only here.
    if (count != RECORD_COUNTS.get(name, 0) or not result['size_matches'] or not size):
        return result

    next_segment = relative_start
    for index in range(count):
        offset = start + PREFIX_SIZE + index * width
        if name == 'Middle ware':
            raw = data[offset:offset + width]
            path = raw[1:].rstrip(b'\0')
            if raw[0] or not path.startswith(b'./') or not re.fullmatch(rb'[ -~]+', path):
                return result
            # Keep archive paths as report text only.
            record = {'offset': offset, 'leading_byte': raw[0], 'path': path.decode('ascii')}
        else:
            segment, length, word = SEGMENT_RECORD.unpack_from(data, offset)
            if segment != next_segment or not length or segment + length > row['stored_size']:
                return result
            next_segment += length
            record = {'offset': offset, 'relative_start': segment, 'size': length,
                      'unknown_u32': word}
        result['records'].append(record)
    if count and name != 'Middle ware' and next_segment != row['stored_size']:
        return result
    # Compare against the stream signature independently of GZIP integrity.
    payload_offset = start + relative_start
    magic = MAGICS['gzip']
    # TODO: Check whether prefix offset +0x04 indicates GZIP compression across versions.
    has_gzip = size >= len(magic) and data[payload_offset:payload_offset + len(magic)] == magic
    result.update(matches_sample_layout=True, payload_offset=payload_offset,
                  gzip_magic_present=has_gzip, kind_matches_gzip_magic=kind == int(has_gzip))
    result['confidence'].update(candidate_count='inferred', candidate_payload_size='inferred',
                                candidate_kind='inferred' if kind == int(has_gzip) else 'unknown')
    for record in result['records']:
        if name == 'Middle ware':
            record['confidence'] = {'leading_byte': 'unknown', 'path': 'confirmed'}
        else:
            record['confidence'] = {'relative_start': 'confirmed', 'size': 'confirmed',
                                    'unknown_u32': 'unknown'}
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
            previous = {'name': member.name, 'offset': offset, 'expected_next': padded_end}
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
    result.update(candidate_headers=sum(alignments.values()), nested_gzip_checked=gzip_checked)
    return result


def analyze_component(data: Data, row: Record, decoded: BinaryIO, max_bytes: int, folder: Path,
                      startup: StartupAnalyzer, elf: ElfAnalyzer, update: UpdateAnalyzer) -> Record:
    # Share the recovered ELF bytes with both the ELF and the update observers.
    def elf_observer(entry: Record, elf_data: bytes) -> None:
        elf.observe(entry, elf_data)
        update.observe(entry, elf_data)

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
        elif (row['name'] == 'Operating System' and 'crc_ok' in component['gzip']
              and component['gzip']['decompressed_size']):
            # Only inspect streams that reached a trailer. Never treat these as verified exports.
            with Inventory(path, row['name'], integrity, startup.observe, elf_observer) as inventory:
                component['unverified_tar_scan'] = inspect_damaged_tar(decoded, inventory)
        else:
            return component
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
    report['layout'] = {'metadata_offset': METADATA_OFFSET, 'table_offset': TABLE_OFFSET, 'payload_offset': PAYLOAD_OFFSET,
                        'row_count': len(COMPONENT_NAMES), 'validated_contiguous_ranges': True}
    startup = StartupAnalyzer()
    elf = ElfAnalyzer()
    update = UpdateAnalyzer()
    for row in profile['components']:
        # Keep small outputs in memory and spill larger ones to disk until validated.
        with tempfile.SpooledTemporaryFile(max_size=CHUNK_BYTES) as decoded:
            component = analyze_component(data, row, decoded, max_bytes, inventory_dir, startup, elf, update)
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
    for component in report['components']:
        if 'mra' in component:
            mra = component['mra']
            lines.append(f"GUI: {mra['exported']} resources from {mra['archives']} MRA archives")
        if 'boot_environment' in component:
            lines.append(f"Boot: {component['boot_environment']['count']} U-Boot environment entries (candidate)")
    reprogramming = report.get('reprogramming', {}).get('binaries', [])
    if reprogramming:
        lines.append(f"Reprogramming: update indicators in {len(reprogramming)} binaries (candidate)")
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
        mapping = header_map(data[:PAYLOAD_OFFSET], report['profile'] != 'unknown')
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
