#!/usr/bin/env python3
"""Check `src/state/pytext.blood` against Python's `str` methods.

Run with the reference interpreter: .venv-plain/bin/python tools/pytext_gate.py [--cases N]
"""
import argparse
import random
import subprocess
import sys

from refenv import BUILD
from refenv import build
from refenv import CACHE

SPACES = [chr(c) for c in range(0x110000) if chr(c).isspace()]
# Neighbours of whitespace share its leading bytes, so they catch loose byte tests.
NEAR = ['\u0084', '\u0086', '\u00a1', '\u167f', '\u1681', '\u1fff', '\u200b', '\u2027', '\u202a',
        '\u202e', '\u2030', '\u205e', '\u2060', '\u2fff', '\u3001', '\ufeff', '\U0001f511', '\u00e9',
        '\x00', '\x08', '\x0e', '\x1b', '\x7f', 'a', 'b', '"', '#']


def cases(count: int):
    yield from ('', 'a', 'a b', *SPACES, *NEAR)
    yield from (a + b for a in SPACES + NEAR for b in SPACES + NEAR)
    rng = random.Random(1)
    for _ in range(count):
        pool = rng.choice([SPACES, SPACES + NEAR, [' ', '\r', '\n', 'a'], NEAR])
        yield ''.join(rng.choice(pool) for _ in range(rng.randrange(14)))


def expected(s: str) -> str:
    row = [str(len(s.lstrip().encode())), str(len(s.rstrip().encode())), s.strip().encode().hex()]
    at = 0
    for kept, text in zip(s.splitlines(True), s.splitlines()):
        row.append(f'{at}:{at + len(text.encode())}:{at + len(kept.encode())}')
        at += len(kept.encode())
    return ' '.join(row)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cases', type=int, default=300_000)
    inputs = list(cases(parser.parse_args().cases))
    build('detect_secrets.pytext_probe.main', 'pytext-probe')
    CACHE.mkdir(exist_ok=True)
    path = CACHE / 'pytext.txt'
    path.write_text(''.join(s.encode().hex() + '\n' for s in inputs))
    got = subprocess.run([BUILD / 'pytext-probe', path], capture_output=True, text=True, check=True)
    rows = got.stdout.split('\n')
    want = [expected(s) for s in inputs]
    want += [''.join(f'{ord(c)} ' for c in SPACES), '']
    bad = [i for i, row in enumerate(want) if i >= len(rows) or rows[i] != row]
    for i in bad[:10]:
        print(f'FAIL {inputs[i:i + 1]!a}\n  python {want[i]}\n  blood  {rows[i:i + 1]}')
    print(f'pytext: {len(inputs)} strings and every code point, {len(bad)} wrong')
    return 1 if bad or len(rows) != len(want) else 0


if __name__ == '__main__':
    sys.exit(main())
