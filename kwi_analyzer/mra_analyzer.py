"""Inventory and extract original resource bytes from CY13 GUI MRA files without unpacking TAR paths."""
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import struct
import tarfile
from typing import BinaryIO, Iterator
import zlib

if __package__:
    from .mui_analyzer import inspect_screen, write_layouts
else:
    from mui_analyzer import inspect_screen, write_layouts

PNG_MAGIC = b'\x89PNG\r\n\x1a\n'
WORD = struct.Struct('<I')
MAX_ARCHIVE = 64 * 1024 * 1024
MAX_RESOURCES = 100_000


def resource_entries(data: bytes) -> Iterator[tuple[int, bytes, bytes]]:
    """An MRA starts with a count, followed by length-prefixed name/data pairs."""
    cursor = 0

    def read_field() -> bytes:
        nonlocal cursor
        length = WORD.unpack_from(data, cursor)[0]
        cursor += WORD.size
        end = cursor + length
        if end > len(data):
            raise ValueError('truncated MRA field')
        field = data[cursor:end]
        cursor = end
        return field

    count = WORD.unpack_from(data)[0]
    cursor = WORD.size
    if count > MAX_RESOURCES:
        raise ValueError('MRA entry limit exceeded')
    for _ in range(count):
        name = read_field()
        payload = read_field()
        yield cursor - len(payload), name, payload
    if cursor != len(data):
        raise ValueError('unexpected bytes after MRA entries')


def validate_png(data: bytes) -> None:
    """Check chunk boundaries and CRCs without decoding or re-encoding pixels."""
    cursor = len(PNG_MAGIC)
    if not data.startswith(PNG_MAGIC) or data[cursor + 4:cursor + 8] != b'IHDR':
        raise ValueError('missing PNG header')
    while cursor + 12 <= len(data):
        length, tag = struct.unpack_from('>I4s', data, cursor)
        # Each chunk has a length, type, body and CRC over type plus body.
        crc_offset = cursor + 8 + length
        if crc_offset + 4 > len(data):
            raise ValueError('truncated PNG chunk')
        expected = struct.unpack_from('>I', data, crc_offset)[0]
        if zlib.crc32(data[cursor + 4:crc_offset]) != expected:
            raise ValueError('PNG checksum mismatch')
        cursor = crc_offset + 4
        if tag == b'IEND':
            if length or cursor != len(data):
                raise ValueError('invalid PNG ending')
            return
    raise ValueError('missing PNG ending')


def safe_part(name: str) -> str:
    # Resource names are individual filenames, never paths or Windows devices.
    if (not re.fullmatch(r'[A-Za-z0-9_# .-]+', name) or name.endswith(('.', ' '))
            or re.fullmatch(r'CON|PRN|AUX|NUL|(?:COM|LPT)[0-9]', name.split('.')[0].rstrip().upper())):
        raise ValueError('unsafe resource name')
    return name


def resources(data: bytes) -> Iterator[tuple[bytes, bytes]]:
    for _, name, payload in resource_entries(data):
        yield name, payload


SIGNATURES = {PNG_MAGIC: 'PNG', b'MCA_': 'MCA', b'MCM_': 'MCM', b'MCT_': 'MCT'}
COLOR_TYPES = {0: 'grayscale', 2: 'RGB', 3: 'indexed', 4: 'grayscale-alpha', 6: 'RGBA'}
# A candidate MUI reference must match its preceding little-endian byte count.
REFERENCE = re.compile(rb'[ -~]+\.(?:png|mca|mcm|mct)\b', re.I)


def mui_names(data: bytes) -> dict[str, list[int]]:
    offsets = defaultdict(list)
    for match in REFERENCE.finditer(data):
        start = match.start()
        if start >= WORD.size and WORD.unpack_from(data, start - WORD.size)[0] == len(match[0]):
            offsets[match[0].decode('ascii')].append(start)
    return dict(offsets)


def resource_info(payload: bytes) -> dict:
    kind = next((name for magic, name in SIGNATURES.items() if payload.startswith(magic)), 'unknown')
    info = dict(type=kind, size=len(payload), sha256=hashlib.sha256(payload).hexdigest(),
                prefix_hex=payload[:8].hex())
    if kind == 'PNG':
        try:
            validate_png(payload)
            if payload[8:12] != b'\x00\x00\x00\x0d':
                raise ValueError('invalid IHDR size')
            width, height, depth, color = struct.unpack_from('>IIBB', payload, 16)
            info['png'] = dict(width=width, height=height, bit_depth=depth,
                               color_type=color, color_format=COLOR_TYPES.get(color, 'unknown'))
        except ValueError as error:
            info['validation_error'] = str(error)
    return info


def analyze_mra(decoded: BinaryIO, folder: Path) -> dict:
    """Export all resource types. Report offsets relative to their enclosing MRA."""
    decoded.seek(0)
    output = folder / 'resources'
    output.mkdir(parents=True)
    archives, entries, errors = [], [], []
    by_hash = defaultdict(list)
    by_name = defaultdict(list)
    screens = []
    layouts = []
    with tarfile.open(fileobj=decoded, mode='r:') as archive:
        for member in archive:
            path = PurePosixPath(member.name)
            suffix = path.suffix.lower()
            if not member.isfile() or suffix not in ('.mra', '.mui'):
                continue
            try:
                if member.size > MAX_ARCHIVE or member.issparse():
                    raise ValueError('oversized or sparse GUI member')
                with archive.extractfile(member) as stream:
                    data = stream.read(MAX_ARCHIVE + 1)
                if suffix == '.mui':
                    names = mui_names(data)
                    screens.append(dict(path=member.name, names=names))
                    layouts.append(inspect_screen(member.name, data, names))
                    continue
                relative = path.relative_to('opt/ftl/gui')
                directory = output.joinpath(*(safe_part(part) for part in relative.with_suffix('').parts))
                record = dict(path=member.name, size=len(data), tar_data_offset=member.offset_data,
                              sha256=hashlib.sha256(data).hexdigest(), complete=False, entries=0)
                archives.append(record)
                record['declared_entries'] = WORD.unpack_from(data)[0]
                directory.mkdir(parents=True, exist_ok=True)
                for offset, raw_name, payload in resource_entries(data):
                    if len(entries) >= MAX_RESOURCES:
                        raise ValueError('GUI entry limit exceeded')
                    name = raw_name.decode('ascii', 'backslashreplace')
                    item = dict(id=len(entries), archive=member.name, name=name,
                                offset=offset, **resource_info(payload))
                    entries.append(item)
                    record['entries'] += 1
                    by_hash[item['sha256']].append(item['id'])
                    by_name[name].append(item['id'])
                    try:
                        filename = safe_part(raw_name.decode('ascii'))
                        target = directory / filename
                        if 'validation_error' in item:
                            raise ValueError(item['validation_error'])
                        with target.open('xb') as destination:
                            destination.write(payload)
                        item['file'] = target.relative_to(folder).as_posix()
                    except (ValueError, FileExistsError) as error:
                        item['skipped'] = str(error)
                        errors.append(dict(archive=member.name, resource=name, error=str(error)))
                record['complete'] = True
            except (ValueError, struct.error, tarfile.TarError) as error:
                errors.append(dict(archive=member.name, error=str(error)))
                if len(entries) >= MAX_RESOURCES:
                    break

    matches = Counter()
    for screen in screens:
        screen['references'] = []
        for name, offsets in screen.pop('names').items():
            candidates = by_name.get(name, [])
            status = 'missing' if not candidates else 'unique' if len(candidates) == 1 else 'ambiguous'
            matches[status] += 1
            screen['references'].append(dict(name=name, offsets=offsets, status=status,
                                              distinct_payloads=len({entries[i]['sha256'] for i in candidates}),
                                              resource_ids=candidates))
    duplicates = {digest: ids for digest, ids in by_hash.items() if len(ids) > 1}
    stats = dict(archives=len(archives), resources=len(entries), exported=sum('file' in item for item in entries),
                 types=Counter(item['type'] for item in entries), unique_resources=len(by_hash),
                 unique_images=len({item['sha256'] for item in entries if item['type'] == 'PNG'}),
                 duplicate_groups=len(duplicates), mui_files=len(screens), mui_name_matches=matches,
                 errors=errors)
    for name, records in [('archives', archives), ('resources', entries), ('duplicates', duplicates),
                          ('mui_references', screens), ('statistics', stats)]:
        with (folder / (name + '.json')).open('x', encoding='utf8') as report:
            json.dump(records, report, indent=2)
            report.write('\n')
    write_layouts(folder.parent / 'mui', layouts, by_name, entries)
    return stats
