#!/usr/bin/env python3
"""CY13 KWI container layout: parsing and byte-level mapping only.

Format knowledge for the observed CY13 profile lives here and returns plain data
(dicts and strings) for the reporting layer to build on. The profile is inferred
from one firmware sample, not a published KWI specification. This module reads
structure only; it decodes no payloads and writes no files.
"""
from __future__ import annotations

import mmap
import re
import struct
from typing import Any, Iterator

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


# The pre-payload layout is fixed except for the variable-length model string,
# so the table and descriptor offsets are derived from the marker and model
# length rather than hardcoded. Distances confirmed on two LHDAEU versions
# (CC83 / LE.40.41 and CC00 / LE.23.92): marker -> table is 4 bytes, table ->
# payload 0xF0, payload -> descriptors 0x644, descriptors -> index 0x34.
TABLE_FROM_MARKER = 4
PAYLOAD_FROM_TABLE = 0xF0
METADATA_FROM_PAYLOAD = 0x644
TABLE_MARKER_BYTES = b'\xff\xff\x00\x00'  # sits at the offset the first header word points to


def parse_profile(data: Data) -> tuple[Record, None] | tuple[None, str]:
    """Match the LHDAEU family: fixed layout, variable model length and order."""
    if len(data) < 0x1000:
        return None, 'too short for a KWI header'
    marker, declared_size, model_length = KWI_HEADER.unpack_from(data)
    table_offset = marker + TABLE_FROM_MARKER
    payload_offset = table_offset + PAYLOAD_FROM_TABLE
    metadata_offset = payload_offset - METADATA_FROM_PAYLOAD
    # The first word points at FF FF 00 00, immediately before the component table.
    if declared_size != len(data) or data[marker:marker + 4] != TABLE_MARKER_BYTES:
        return None, 'header does not match the LHDAEU layout'
    if not (0 <= model_length <= MAX_MODEL_BYTES) or not 0x1000 <= metadata_offset < payload_offset <= len(data):
        return None, 'header geometry out of range'
    try:
        model = ascii_field(data[KWI_HEADER.size:KWI_HEADER.size + model_length])  # may be empty
        if model and not re.fullmatch(r'[A-Za-z0-9._-]+', model):
            return None, 'invalid model identifier'
        rows, names, versions, expected_offset = [], [], set(), 0
        for index in range(len(COMPONENT_NAMES)):
            descriptor_start = metadata_offset + index * METADATA_STRIDE
            component_name = ascii_field(data[descriptor_start + NAME_OFFSET:descriptor_start + NAME_OFFSET + FIELD_SIZE])
            version = ascii_field(data[descriptor_start + VERSION_OFFSET:descriptor_start + VERSION_OFFSET + FIELD_SIZE])
            stored_size, relative_offset = TABLE_ROW.unpack_from(data, table_offset + index * TABLE_ROW.size)
            absolute_offset = payload_offset + relative_offset
            # Require contiguous ranges so a different layout cannot silently shift exports.
            if (stored_size < PREFIX_SIZE or relative_offset != expected_offset
                    or absolute_offset + stored_size > len(data)):
                return None, f'component {index}: unexpected range, gap or overlap'
            if not re.fullmatch(r'[A-Za-z0-9._-]+', version):
                return None, f'component {index}: unexpected version field'
            names.append(component_name)
            versions.add(version)
            rows.append({'index': index, 'name': component_name, 'version': version,
                         'offset': absolute_offset, 'relative_offset': relative_offset, 'stored_size': stored_size})
            expected_offset += stored_size
        if payload_offset + expected_offset != len(data):
            return None, 'components do not cover the payload region'
        # The component set is fixed; only the order varies between versions.
        if set(names) != set(COMPONENT_NAMES):
            return None, 'component names are not the expected set'
    except (UnicodeError, ValueError, struct.error) as exc:
        return None, str(exc)
    version = next(iter(versions)) if len(versions) == 1 else '/'.join(sorted(versions))
    profile = {'model': model, 'components': rows, 'version': version,
               'table_offset': table_offset, 'payload_offset': payload_offset,
               'metadata_offset': metadata_offset}
    # The version also appears as a BCD word in the header (each byte's hex digits
    # are the decimal digits: LE.40.41 -> 0x4041, LE.23.92 -> 0x2392).
    pair = re.search(r'(\d\d)\.(\d\d)$', version)
    if pair:
        bcd = bytes([int(pair.group(1), 16), int(pair.group(2), 16)])
        at = data.find(bcd, KWI_HEADER.size, table_offset)
        if at >= 0:
            profile['version_bcd'] = {'hex': bcd.hex(), 'offset': at}
    return profile, None


def header_fields(header: bytes) -> Iterator[tuple[int, int, str, str, str]]:
    """Yield absolute offset, width, encoding, confidence and label for the observed profile."""
    def candidate(offset: int, expected: int) -> str:
        # A match supports the interpretation only for this sample.
        observed = int.from_bytes(header[offset:offset + WORD_SIZE], 'big')
        return 'inferred' if observed == expected else 'unknown'

    # Geometry derived from the header so the map works regardless of model length.
    marker = int.from_bytes(header[0:4], 'big')
    TABLE_OFFSET = marker + TABLE_FROM_MARKER
    PAYLOAD_OFFSET = TABLE_OFFSET + PAYLOAD_FROM_TABLE
    METADATA_OFFSET = PAYLOAD_OFFSET - METADATA_FROM_PAYLOAD
    INDEX_OFFSET = METADATA_OFFSET - 0x34
    EXPECTED_MARKER = marker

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
    PAYLOAD_OFFSET = int.from_bytes(header[0:4], 'big') + TABLE_FROM_MARKER + PAYLOAD_FROM_TABLE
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
