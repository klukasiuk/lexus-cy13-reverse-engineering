"""Offline dictionary attack against the rootfs shadow password hashes.

Security research on the owner's own firmware. Implements md5crypt ($1$) in pure
Python (hashlib only) so it runs anywhere, including Windows, without the Unix
`crypt` module. Reads a hash from the command line or from an accounts_auth.json
produced by credentials_analyzer, runs a candidate list (built-in weak/vendor
guesses, plus an optional wordlist) with light mangling, and reports any match.

Usage:
    python kwi_analyzer/crack_hash.py --hash '$1$salt$digest'
    python kwi_analyzer/crack_hash.py --accounts path/to/accounts_auth.json
    python kwi_analyzer/crack_hash.py --accounts ... --wordlist rockyou.txt

This recovers only weak passwords; absence of a match does not prove the hash
is strong, only that these candidates missed.
"""
from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import sys
import time
from pathlib import Path

_ITOA64 = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'


def _to64(value: int, count: int) -> str:
    out = []
    for _ in range(count):
        out.append(_ITOA64[value & 0x3F])
        value >>= 6
    return ''.join(out)


def md5crypt(password: bytes, salt: bytes) -> str:
    """BSD/Linux md5crypt ($1$). Pure hashlib; matches crypt(3) output."""
    magic = b'$1$'
    primary = hashlib.md5(password + magic + salt)
    alternate = hashlib.md5(password + salt + password).digest()
    length = len(password)
    i = length
    while i > 0:
        primary.update(alternate[:min(16, i)])
        i -= 16
    i = length
    while i:
        primary.update(b'\x00' if i & 1 else password[:1])
        i >>= 1
    final = primary.digest()
    for i in range(1000):
        ctx = hashlib.md5()
        ctx.update(password if i & 1 else final)
        if i % 3:
            ctx.update(salt)
        if i % 7:
            ctx.update(password)
        ctx.update(final if i & 1 else password)
        final = ctx.digest()
    rearranged = (
        _to64((final[0] << 16) | (final[6] << 8) | final[12], 4)
        + _to64((final[1] << 16) | (final[7] << 8) | final[13], 4)
        + _to64((final[2] << 16) | (final[8] << 8) | final[14], 4)
        + _to64((final[3] << 16) | (final[9] << 8) | final[15], 4)
        + _to64((final[4] << 16) | (final[10] << 8) | final[5], 4)
        + _to64(final[11], 2)
    )
    return magic.decode() + salt.decode() + '$' + rearranged


# Curated candidates: generic weak passwords plus vendor/automotive terms likely
# for a Denso/Toyota/Lexus service image. Mangling is applied on top of these.
BASE_WORDS = [
    'root', 'toor', 'admin', 'administrator', 'password', 'passwd', 'pass',
    'service', 'engineer', 'engineering', 'factory', 'dealer', 'develop',
    'developer', 'debug', 'test', 'guest', 'user', 'login', 'linux', 'default',
    'denso', 'toyota', 'lexus', 'fujitsu', 'ften', 'ftenbb', 'entune', 'enform',
    'navi', 'navigation', 'display', 'audio', 'headunit', 'daudio', 'carplay',
    'renesas', 'rmobile', 'busybox', 'secret', 'changeme', 'letmein', 'welcome',
    'qwerty', 'abc123', 'temp', 'maintenance', 'super', 'system', 'console',
    '', 'a', '1234', '12345', '123456', '1234567', '12345678', '0000', '1111',
    '13cy', 'lhdaeu', 'cy13', 'da', 'repro',
]
SUFFIXES = ['', '1', '12', '123', '1234', '12345', '!', '01', '00', '0', '2013',
            '2012', '2011', '2016', '13', '#', '@']


def candidates(wordlist: Path | None):
    seen = set()

    def emit(word: str):
        if word not in seen:
            seen.add(word)
            return word
        return None

    def mangled(word: str):
        forms = {word, word.lower(), word.upper(), word.capitalize()}
        for form in forms:
            for suffix in SUFFIXES:
                out = emit(form + suffix)
                if out is not None:
                    yield out

    for word in BASE_WORDS:
        yield from mangled(word)
    if wordlist is not None:
        with wordlist.open('r', encoding='utf-8', errors='replace') as handle:
            for raw in handle:
                word = raw.rstrip('\r\n')
                out = emit(word)
                if out is not None:
                    yield out


def split_hash(crypt_text: str):
    if not crypt_text.startswith('$1$'):
        raise ValueError('only md5crypt ($1$) hashes are supported')
    parts = crypt_text.split('$')
    # ['', '1', salt, digest]
    if len(parts) != 4:
        raise ValueError('malformed md5crypt string')
    return parts[2]


def crack(crypt_text: str, wordlist: Path | None):
    salt = split_hash(crypt_text).encode()
    start = time.time()
    tried = 0
    for word in candidates(wordlist):
        tried += 1
        if md5crypt(word.encode('utf-8', 'surrogateescape'), salt) == crypt_text:
            return word, tried, time.time() - start
    return None, tried, time.time() - start


def load_targets(args):
    if args.hash:
        return [('(cli)', args.hash)]
    data = json.loads(Path(args.accounts).read_text(encoding='utf-8'))
    targets = []
    for entry in data.get('shadow_status', []):
        if entry.get('status', '').startswith('hash:') and entry.get('crypt', '').startswith('$1$'):
            targets.append((entry['name'], entry['crypt']))
    return targets


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--hash', help="a single md5crypt string, e.g. '$1$salt$digest'")
    parser.add_argument('--accounts', help='path to accounts_auth.json')
    parser.add_argument('--wordlist', type=Path, help='optional newline-delimited wordlist')
    args = parser.parse_args(argv)
    if not args.hash and not args.accounts:
        parser.error('give --hash or --accounts')

    targets = load_targets(args)
    if not targets:
        print('no md5crypt hashes to test')
        return 0
    found_any = False
    for name, crypt_text in targets:
        password, tried, elapsed = crack(crypt_text, args.wordlist)
        rate = tried / elapsed if elapsed else 0
        if password is not None:
            found_any = True
            print(f'[FOUND] {name}: "{password}"  ({tried:,} tried, {elapsed:.1f}s, {rate:,.0f}/s)')
        else:
            print(f'[no match] {name}: {tried:,} candidates tried in {elapsed:.1f}s ({rate:,.0f}/s)')
    return 0 if found_any else 2


if __name__ == '__main__':
    sys.exit(main())
