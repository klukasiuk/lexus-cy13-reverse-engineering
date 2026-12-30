"""Extract the U-Boot default environment embedded in the Boot component.

The environment is a block of NUL-separated KEY=VALUE pairs. Pairs and values
are confirmed by direct read; the surrounding framing is candidate only. This
reads values only: it does not resolve ${var} references or execute commands.
"""
import re

# TODO: Confirm the environment framing and pair layout against another sample.
BOOT_ENV_PAIR = re.compile(rb'[A-Za-z_][A-Za-z0-9_]*=[\x20-\x7e]*')
BOOT_ENV_MIN_PAIRS = 5  # Reject short printable runs that are not an environment.
BOOT_ENV_MAX_PAIRS = 4096


def scan_boot_environment(segment, base_offset: int) -> dict | None:
    """Locate the longest contiguous run of NUL-separated KEY=VALUE pairs.

    Offsets in the result are absolute within the firmware. Candidate framing only.
    """
    best: list[tuple[int, bytes]] = []
    run: list[tuple[int, bytes]] = []
    offset = 0
    for token in bytes(segment).split(b'\0'):
        if BOOT_ENV_PAIR.fullmatch(token):
            run.append((offset, token))
        else:
            if len(run) > len(best):
                best = run
            run = []
        offset += len(token) + 1
    if len(run) > len(best):
        best = run
    if len(best) < BOOT_ENV_MIN_PAIRS:
        return None
    pairs = []
    for pair_offset, token in best[:BOOT_ENV_MAX_PAIRS]:
        key, _, value = token.partition(b'=')
        pairs.append({'offset': base_offset + pair_offset,
                      'key': key.decode('ascii'), 'value': value.decode('ascii')})
    return {'confidence': 'candidate', 'start_offset': base_offset + best[0][0],
            'count': len(best), 'truncated': len(best) > BOOT_ENV_MAX_PAIRS, 'pairs': pairs}
