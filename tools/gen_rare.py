#!/usr/bin/env python3
"""Writes the table in src/api/careful.blood: the characters that Python versions disagree about.

Runs each version in Docker: `tools/gen_rare.py`. A new version of Python with newer Unicode tables belongs into
VERSIONS here and, with its `unicodedata.unidata_version`, into `UNICODE` in python/bloody_secrets/_scan.py.
"""
import re
import subprocess
from pathlib import Path

VERSIONS = ('3.8', '3.9', '3.10', '3.11', '3.13', '3.14', '3.15')
PORTED = '3.12'
OUT = Path(__file__).resolve().parent.parent / 'src/api/careful.blood'
# Ranges closer than this become one. A few more characters are then left to Python.
GAP = 64
# One line for each character: everything that a scan can ask about it.
ASK = r'''
import re, sys
classes = [re.compile(c) for c in (r'\w', r'\s', r'\d')]
for i in range(0x110000):
    c = chr(i)
    texts = [t.encode('utf-8', 'surrogatepass').hex() for t in (c.lower(), c.upper(), c.casefold())]
    print(c.isalnum(), c.isspace(), c.isprintable(), *texts, *(bool(p.match(c)) for p in classes))
'''


def ask(version: str) -> list:
    image = f'python:{version}-slim'
    return subprocess.run(
        ['docker', 'run', '--rm', image, 'python', '-c', ASK], check=True, stdout=subprocess.PIPE, text=True,
    ).stdout.splitlines()


def main() -> None:
    ported = ask(PORTED)
    different = set()
    for version in VERSIONS:
        different |= {i for i, (ours, theirs) in enumerate(zip(ported, ask(version))) if ours != theirs}
    ranges = []
    for i in sorted(different):
        if ranges and i - ranges[-1][1] < GAP:
            ranges[-1][1] = i
        else:
            ranges.append([i, i])
    # `has_rare` skips whatever starts with a smaller byte.
    assert chr(ranges[0][0]).encode()[0] >= 0xc6
    entries = [f'({first:#x}, {last:#x}),' for first, last in ranges]
    lines = [' '.join(entries[i:i + 4]) for i in range(0, len(entries), 4)]
    table = '\n'.join([f'priv const RARE: [(u32, u32); {len(ranges)}] = [', *(f'    {line}' for line in lines), ']'])
    text, count = re.subn(r'priv const RARE: .*?\n\]', table, OUT.read_text(), flags=re.S)
    assert count == 1
    OUT.write_text(text)
    print(f'{len(different)} characters in {len(ranges)} ranges')


if __name__ == '__main__':
    main()
