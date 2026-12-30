#!/usr/bin/env python3
"""Read-only Lexus CY13 KWI inspector. Python 3.10+, standard library only.

The CY13 profile is inferred from one firmware sample, not a published KWI
specification. Unknown variants get a generic scan, not guessed components.
Run with --help. Extraction is opt-in; never writes to the input file.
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
import zlib

VERSION = '0.1.0'
TABLE, META, BASE, COUNT = 0x15F5, 0x10AC, 0x16E5, 12
CHUNK = 64 * 1024
MIB = 1024 * 1024
NAMES = ('SH Base', 'Middle ware', 'Operating System', 'Kernel', 'Device Driver',
         'Navigation', 'Bluetooth', 'Audio', 'GUI', 'Voice Recognition', 'Boot', 'BootSig')
MAGICS = {'gzip': b'\x1f\x8b\x08', 'ELF': b'\x7fELF', 'uImage': b'\x27\x05\x19\x56',
          'squashfs (LE)': b'hsqs', 'squashfs (BE)': b'sqsh', 'ZIP': b'PK\x03\x04',
          'XZ': b'\xfd7zXZ\x00', 'TAR marker': b'ustar\x00'}


def ascii_field(data):
    return data.split(b'\0', 1)[0].decode('ascii').strip()


def chunks(data, start, end):
    for pos in range(start, end, CHUNK):
        yield data[pos:min(end, pos + CHUNK)]


def hashes(data, start, end):
    sha = hashlib.sha256()
    crc = 0
    for block in chunks(data, start, end):
        sha.update(block)
        crc = zlib.crc32(block, crc)
    return {'sha256': sha.hexdigest(), 'crc32': f'{crc:08x}'}


def entropy(data, start, end):
    # Up to three non-overlapping 64 KiB samples: start, middle, end.
    size = end - start
    width = min(CHUNK, size // 3) if size >= 3 else size
    if not width:
        return {'bits_per_byte': None, 'bytes_sampled': 0}
    offsets = sorted(set((start, start + (size - width) // 2, end - width)))
    counts = Counter()
    for off in offsets:
        counts.update(data[off:off + width])
    n = sum(counts.values())
    return {'bits_per_byte': round(-sum((v/n)*math.log2(v/n) for v in counts.values()), 4),
            'bytes_sampled': n}


def signatures(data, limit=32):
    result = {}
    for name, magic in MAGICS.items():
        offsets, pos = [], 0
        while len(offsets) < limit:
            pos = data.find(magic, pos)
            if pos < 0:
                break
            offsets.append(pos)
            pos += len(magic)
        if offsets:
            result[name] = {'offsets': offsets, 'more': pos >= 0 and data.find(magic, pos) >= 0}
    return result


def parse_profile(data):
    """Strictly match the observed layout; reject truncation or changed names."""
    if len(data) < BASE:
        return None, 'too short for CY13 header'
    marker, declared, model_len = struct.unpack_from('>III', data, 0)
    if marker != TABLE - 4 or declared != len(data) or not 1 <= model_len <= 32:
        return None, 'header fields do not match observed CY13 layout'
    try:
        model = ascii_field(data[12:12 + model_len])
        if not re.fullmatch(r'[A-Za-z0-9._-]+', model):
            raise ValueError('invalid model identifier')
        rows, expected = [], 0
        for i, name in enumerate(NAMES):
            meta = META + i * 92
            found = ascii_field(data[meta:meta + 32])
            version = ascii_field(data[meta + 48:meta + 80])
            size, rel = struct.unpack_from('<II', data, TABLE + i * 8)
            if found != name or size < 12 or rel != expected or BASE + rel + size > len(data):
                return None, f'component {i}: unexpected name, range, gap or overlap'
            if not re.fullmatch(r'[A-Za-z0-9._-]+', version):
                return None, f'component {i}: unexpected version field'
            rows.append({'index': i, 'name': found, 'version': version,
                         'offset': BASE + rel, 'relative_offset': rel, 'stored_size': size})
            expected += size
        if BASE + expected != len(data):
            return None, 'components do not cover the observed payload region'
    except (UnicodeError, ValueError, struct.error) as exc:
        return None, str(exc)
    return {'model': model, 'components': rows}, None


def inflate(data, start, end, out, max_bytes):
    """Check a single observed GZIP member, with explicit CRC/ISIZE reporting.

    This profile handles GZIP headers with FLG == 0 only. No repair is attempted.
    """
    result = {'status': 'invalid'}
    if end - start < 18 or data[start:start+3] != MAGICS['gzip']:
        return dict(result, error='missing or incomplete gzip header')
    if data[start+3] != 0:
        return {'status': 'unsupported', 'error': 'gzip optional header fields not implemented'}
    decoder = zlib.decompressobj(-15)
    crc = total = 0
    trailer = None
    try:
        for pos in range(start + 10, end, CHUNK):
            block = data[pos:min(end, pos + CHUNK)]
            while block:
                raw = decoder.decompress(block, min(MIB, max_bytes - total + 1))
                total += len(raw)
                if total > max_bytes:
                    return {'status': 'limit', 'error': 'decompression size limit exceeded'}
                crc = zlib.crc32(raw, crc)
                out.write(raw)
                if decoder.eof:
                    trailer = pos + min(end - pos, CHUNK) - len(decoder.unused_data)
                    break
                block = decoder.unconsumed_tail
            if decoder.eof:
                break
    except zlib.error as exc:
        return dict(result, error=str(exc), decompressed_size=total)
    if trailer is None or trailer + 8 > end:
        return dict(result, error='truncated deflate stream or gzip trailer', decompressed_size=total)
    stored_crc, stored_size = struct.unpack_from('<II', data, trailer)
    result.update(decompressed_size=total, stored_isize=stored_size,
                  computed_crc32=f'{crc:08x}', stored_crc32=f'{stored_crc:08x}',
                  crc_ok=crc == stored_crc, isize_ok=(total & 0xffffffff) == stored_size,
                  trailing_bytes=end - trailer - 8)
    if result['crc_ok'] and result['isize_ok'] and result['trailing_bytes'] == 0:
        result['status'] = 'valid'
    else:
        result['error'] = 'gzip CRC, ISIZE or trailing bytes mismatch'
    return result


def uimage(file, size):
    """Validate legacy U-Boot uImage header and payload CRC (not a signature)."""
    head = file.read(64)
    if len(head) != 64 or head[:4] != MAGICS['uImage']:
        return None
    _, hcrc, stamp, length, load, entry, dcrc = struct.unpack_from('>7I', head)
    result = {'name': head[32:64].split(b'\0', 1)[0].decode('ascii', 'replace'),
              'timestamp_utc': datetime.fromtimestamp(stamp, timezone.utc).isoformat(),
              'payload_size': length, 'load_address': f'0x{load:08x}',
              'entry_address': f'0x{entry:08x}', 'os_id': head[28],
              'architecture_id': head[29], 'image_type_id': head[30],
              'compression_id': head[31], 'header_crc_ok': zlib.crc32(head[:4]+b'\0'*4+head[8:]) == hcrc}
    if length > size - 64:
        return dict(result, payload_crc_ok=False, error='declared payload exceeds archive member')
    crc, remaining = 0, length
    while remaining:
        block = file.read(min(CHUNK, remaining))
        if not block:
            return dict(result, payload_crc_ok=False, error='truncated payload')
        crc = zlib.crc32(block, crc)
        remaining -= len(block)
    return dict(result, payload_crc_ok=crc == dcrc, trailing_bytes=size - 64 - length)


def inspect_tar(out, max_entries=100_000):
    """Enumerate TAR metadata without unpacking paths, links or device nodes."""
    out.seek(0)
    result = {'status': 'parsed', 'entries': 0, 'regular_files': 0, 'elf_files': 0,
              'uimages': [], 'extensions': {}}
    ext = Counter()
    try:
        with tarfile.open(fileobj=out, mode='r:') as tar:
            for member in tar:
                if result['entries'] >= max_entries:
                    result['status'] = 'entry_limit'
                    break
                result['entries'] += 1
                if not member.isfile():
                    continue
                result['regular_files'] += 1
                ext[Path(member.name).suffix.lower() or '(none)'] += 1
                file = tar.extractfile(member)
                if file is None:
                    continue
                with file:
                    magic = file.read(4)
                    if magic == MAGICS['ELF']:
                        result['elf_files'] += 1
                    elif magic == MAGICS['uImage']:
                        file.seek(0)
                        image = uimage(file, member.size)
                        if image is not None:
                            result['uimages'].append(dict(image, member=member.name))
    except (tarfile.TarError, OSError, ValueError, EOFError) as exc:
        result.update(status='invalid_or_not_tar', error=str(exc))
    result['extensions'] = dict(ext.most_common(30))
    return result


def inspect(data, filename, max_bytes, extract_dir):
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
    report['layout'] = {'metadata_offset': META, 'table_offset': TABLE, 'payload_offset': BASE,
                        'row_count': COUNT, 'validated_contiguous_ranges': True}
    for comp in profile['components']:
        start, size = comp['offset'], comp['stored_size']
        end = start + size
        comp.update(hashes=hashes(data, start, end), entropy_sample=entropy(data, start, end),
                    kind='opaque', prefix_length_12_hex=data[start:start+12].hex())
        if data[start+12:start+15] == MAGICS['gzip']:
            comp['kind'] = 'gzip'
            with tempfile.TemporaryFile() as out:
                info = inflate(data, start+12, end, out, max_bytes)
                comp['gzip'] = info
                if info['status'] == 'valid':
                    comp['tar'] = inspect_tar(out)
                    if extract_dir is not None:
                        suffix = '.tar' if comp['tar']['status'] == 'parsed' else '.raw'
                        name = f"{comp['index']:02d}_{comp['name'].replace(' ', '_')}{suffix}"
                        out.seek(0)
                        with (extract_dir / name).open('xb') as dest:
                            shutil.copyfileobj(out, dest, length=CHUNK)
                        comp['extracted_file'] = name
                else:
                    report['warnings'].append(f"{comp['name']}: {info['status']} gzip; not exported")
        elif extract_dir is not None:
            name = f"{comp['index']:02d}_{comp['name'].replace(' ', '_')}.bin"
            with (extract_dir / name).open('xb') as dest:
                for block in chunks(data, start, end):
                    dest.write(block)
            comp['extracted_file'] = name
        report['components'].append(comp)
    return report


def summary(report):
    print(f"File: {report['filename']} ({report['size']:,} bytes)")
    print(f"SHA-256: {report['hashes']['sha256']}")
    print(f"CRC32: {report['hashes']['crc32']} | Profile: {report['profile']}")
    if 'model' in report:
        print(f"Model: {report['model']}")
        print(f"{'Component':<20} {'Version':<12} {'Offset':>12} {'Bytes':>12} {'GZIP':>12}")
        for c in report['components']:
            print(f"{c['name']:<20} {c['version']:<12} 0x{c['offset']:010x} {c['stored_size']:12,} {c.get('gzip', {}).get('status', '-'):>12}")
            for u in c.get('tar', {}).get('uimages', []):
                print(f"  uImage: {u['name']} | header CRC: {u['header_crc_ok']} | data CRC: {u['payload_crc_ok']}")
    else:
        for name, hits in report['signature_hits_unverified'].items():
            print(f"  {name}: {', '.join(hex(x) for x in hits['offsets'])}" + (' ...' if hits['more'] else ''))
    for warning in report['warnings']:
        print('NOTE: ' + warning)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('firmware', type=Path, help='KWI file (opened read-only)')
    parser.add_argument('--json', type=Path, metavar='REPORT', help='write JSON report to a new file')
    parser.add_argument('--extract', type=Path, metavar='NEW_DIR', help='export local component copies to a new directory (no TAR path extraction)')
    parser.add_argument('--max-mib', type=int, default=512, help='max decompressed MiB per component (default: 512)')
    args = parser.parse_args(argv)
    if not 1 <= args.max_mib <= 4096:
        parser.error('--max-mib must be between 1 and 4096')
    try:
        if not args.firmware.is_file() or args.firmware.stat().st_size == 0:
            raise ValueError('input must be a non-empty regular file')
        if args.json and (args.json.exists() or args.json.is_symlink()):
            raise FileExistsError(f'will not overwrite {args.json}')
        if args.extract:
            args.extract.mkdir(exist_ok=False)
        with args.firmware.open('rb') as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as data:
            report = inspect(data, args.firmware.name, args.max_mib*MIB, args.extract)
        summary(report)
        if args.json:
            with args.json.open('x', encoding='utf-8') as output:
                json.dump(report, output, indent=2, ensure_ascii=False)
                output.write('\n')
        return 0
    except (OSError, ValueError, OverflowError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
