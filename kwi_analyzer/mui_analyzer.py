"""Read-only, sample-specific MUI layout observations. No rendering assumptions."""
from collections import Counter
import json
from pathlib import Path, PurePosixPath
import re
import struct

# All offsets are bytes from the start of the MUI unless relative to a filename.
CANVAS_OFFSET = 20
SCREEN_NAME_OFFSET = 56
WORD = struct.Struct('<I')
# Candidate bitmap records have seven words preceding the length-prefixed name.
BITMAP_FIELDS = struct.Struct('<ii5I')
BITMAP_TAG = 6
# The observed name suffix contains a pair of 32-bit sizes and a packed 16-bit pair.
SIZE_OFFSET = 20
PACKED_SIZE_OFFSET = 52
MAX_LABEL_BYTES = 128


def bitmap_candidate(data: bytes, offset: int, name: str) -> dict | None:
    fields_start = offset - WORD.size - BITMAP_FIELDS.size
    suffix = offset + len(name)
    if fields_start < WORD.size or suffix + PACKED_SIZE_OFFSET + WORD.size > len(data):
        return None
    x, y, *other = BITMAP_FIELDS.unpack_from(data, fields_start)
    if other[-1] != BITMAP_TAG:
        return None
    # Require the independent trailing signature seen in the observed bitmap records.
    if struct.unpack_from('<II', data, suffix + 28) != (2, 5):
        return None
    # Look back for a length-prefixed label ending exactly at the candidate X field.
    for size in range(1, min(MAX_LABEL_BYTES, fields_start - WORD.size) + 1):
        start = fields_start - size
        if WORD.unpack_from(data, start - WORD.size)[0] != size:
            continue
        label = data[start:fields_start]
        if re.fullmatch(rb'[ -~]+', label):
            return dict(filename_offset=offset, name=name, label=label.decode('ascii'),
                        label_offset=start, candidate_x=x, candidate_y=y,
                        size32=struct.unpack_from('<II', data, suffix + SIZE_OFFSET),
                        size16=struct.unpack_from('<HH', data, suffix + PACKED_SIZE_OFFSET))
    return None


def inspect_screen(path: str, data: bytes, names: dict) -> dict:
    screen = dict(path=path, size=len(data), bitmaps=[], unmatched_png_offsets=[])
    if len(data) < SCREEN_NAME_OFFSET + WORD.size:
        return dict(screen, error='truncated MUI header')
    screen['candidate_canvas'] = struct.unpack_from('<II', data, CANVAS_OFFSET)
    length = WORD.unpack_from(data, SCREEN_NAME_OFFSET)[0]
    start = SCREEN_NAME_OFFSET + WORD.size
    identifier = data[start:start + length]
    if length and len(identifier) == length and re.fullmatch(rb'[ -~]+', identifier):
        screen['identifier'] = identifier.decode('ascii')
        screen['matches_filename'] = screen['identifier'] == PurePosixPath(path).stem
    else:
        screen['error'] = 'unrecognized screen identifier'
    for name, offsets in names.items():
        if not name.lower().endswith('.png'):
            continue
        for offset in offsets:
            candidate = bitmap_candidate(data, offset, name)
            if candidate:
                screen['bitmaps'].append(candidate)
            else:
                screen['unmatched_png_offsets'].append(offset)
    screen['bitmaps'].sort(key=lambda item: item['filename_offset'])
    return screen


def write_layouts(folder: Path, screens: list[dict], by_name: dict, resources: list[dict]) -> None:
    """Compare both size pairs against every exact filename match in the MRA index."""
    folder.mkdir()
    counts = Counter()
    canvases = Counter()
    for screen in screens:
        if 'candidate_canvas' in screen:
            width, height = screen['candidate_canvas']
            canvases[f'{width}x{height}'] += 1
        counts['identifier_matches'] += int(screen.get('matches_filename', False))
        counts['unmatched_png_offsets'] += len(screen['unmatched_png_offsets'])
        counts['bitmap_candidates'] += len(screen['bitmaps'])
        for bitmap in screen['bitmaps']:
            ids = by_name.get(bitmap['name'], [])
            bitmap['resource_ids'] = ids
            counts['with_resource'] += bool(ids)
            for field in ('size32', 'size16'):
                matches = []
                for index in ids:
                    png = resources[index].get('png')
                    if png and bitmap[field] == (png['width'], png['height']):
                        matches.append(index)
                bitmap[field + '_matches'] = matches
                counts[field + '_matches'] += bool(matches)
    stats = dict(screens=len(screens), canvases=canvases, **counts)
    for name, records in [('screens', screens), ('statistics', stats)]:
        with (folder / (name + '.json')).open('x', encoding='utf8') as output:
            json.dump(records, output, indent=2)
            output.write('\n')
