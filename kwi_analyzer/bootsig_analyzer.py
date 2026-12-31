"""Decode the BootSig component and try to identify what it digests.

BootSig's payload parses as a list of fixed records, each a little-endian 32-bit
length followed by a 16-byte (MD5-sized) digest, with a short trailer. At 52
payload bytes it is far too small to be an RSA signature, so it reads as an
integrity manifest rather than the RSA-PSS signature the updater verifies
(see docs/firmware-update.md).

For each record this hashes candidate byte ranges truncated to the record's
length, over both raw and GZIP-decoded component data, and reports any match.
The record lengths observed are small (< 1 MiB), so only that many decoded
bytes are produced per component. Read-only; a match is evidence for this
sample, not proof of the scheme.
"""
import hashlib
import struct
import zlib

CHUNK = 1 << 20
RECORD = struct.Struct('<I')          # 4-byte little-endian length, then 16-byte digest
DIGEST_LEN = 16
RSA_SIGNATURE_LENS = (128, 256, 384, 512)  # 1024..4096-bit RSA


def _decode_first(data, start, end, n):
    """Raw-inflate up to n bytes of a GZIP stream whose magic is at `start`."""
    decoder = zlib.decompressobj(-zlib.MAX_WBITS)  # skip the 10-byte GZIP header below
    out = bytearray()
    pos = start + 10
    while pos < end and len(out) < n:
        block = data[pos:min(end, pos + CHUNK)]
        out += decoder.decompress(block, n - len(out))
        if decoder.eof:
            break
        pos += len(block)
        block = decoder.unconsumed_tail
        while block and len(out) < n:
            out += decoder.decompress(block, n - len(out))
            block = decoder.unconsumed_tail
    return bytes(out[:n])


def _md5(b):
    return hashlib.md5(b).hexdigest()


def analyze_bootsig(data, components) -> dict | None:
    bootsig = next((c for c in components if c['name'] == 'BootSig'), None)
    if not bootsig or not bootsig.get('prefix', {}).get('payload_offset'):
        return None
    start = bootsig['prefix']['payload_offset']
    end = bootsig['offset'] + bootsig['stored_size']
    payload = bytes(data[start:end])

    records = []
    pos = 0
    while pos + RECORD.size + DIGEST_LEN <= len(payload):
        length = RECORD.unpack_from(payload, pos)[0]
        digest = payload[pos + RECORD.size:pos + RECORD.size + DIGEST_LEN].hex()
        records.append({'length': length, 'md5': digest})
        pos += RECORD.size + DIGEST_LEN
    trailer = payload[pos:].hex()

    # Candidate byte sources, truncated to each record's length.
    def sources_for(length):
        yield ('file', lambda: bytes(data[0:length]))
        for c in components:
            if c['name'] == 'BootSig':
                continue
            po = c.get('prefix', {}).get('payload_offset', c['offset'])
            cend = c['offset'] + c['stored_size']
            yield (f"{c['name']} raw payload", lambda po=po, cend=cend: bytes(data[po:min(cend, po + length)]))
            if c.get('prefix', {}).get('gzip_magic_present'):
                yield (f"{c['name']} decoded", lambda po=po, cend=cend: _decode_first(data, po, cend, length))

    for record in records:
        record['source'] = None
        want = record['md5']
        for label, get in sources_for(record['length']):
            try:
                chunk = get()
            except (zlib.error, ValueError):
                continue
            if len(chunk) == record['length'] and _md5(chunk) == want:
                record['source'] = label
                break

    sourced = all(r['source'] for r in records)
    return {'confidence': 'confirmed' if sourced else 'candidate',
            'payload_bytes': len(payload),
            'looks_like_rsa_signature': len(payload) in RSA_SIGNATURE_LENS,
            'format': 'records of [uint32 LE length][16-byte MD5], plus trailer',
            'records': records, 'trailer_hex': trailer}
