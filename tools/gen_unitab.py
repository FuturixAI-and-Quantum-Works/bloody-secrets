#!/usr/bin/env python3
"""Write src/cli/unitab.blood: the character classes of the reference's Python 3.12 (Unicode 15.0).

    .venv-plain/bin/python tools/gen_unitab.py
"""
import sys
import unicodedata
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / 'src/cli/unitab.blood'
TABLES = [
    ('UNPRINTABLE', 'Characters `str.isprintable` refuses.', lambda c: not c.isprintable()),
    ('WORD', r'Characters `\w` matches.', lambda c: c.isalnum() or c == '_'),
    ('DECIMAL', r'Characters `\d` matches. Every range starts at a digit zero.', str.isdecimal),
]


def ranges(keep) -> list:
    found, start = [], None
    for code in range(0x110001):
        inside = code < 0x110000 and keep(chr(code))
        if inside and start is None:
            start = code
        elif not inside and start is not None:
            found.append((start, code - 1))
            start = None
    return found


def main() -> None:
    if unicodedata.unidata_version != '15.0.0':
        sys.exit('run this with the reference Python 3.12')
    lines = [
        '/// Character classes of Python 3.12. Written by tools/gen_unitab.py; do not edit.',
        'namespace detect_secrets.cli',
    ]
    for name, doc, keep in TABLES:
        found = ranges(keep)
        if name == 'DECIMAL':
            assert all(unicodedata.decimal(chr(lo)) == 0 and (hi - lo + 1) % 10 == 0
                       for lo, hi in found)
        lines += ['', f'/// {doc}', f'priv const {name}: [(u32, u32); {len(found)}] = [']
        row = '   '
        for lo, hi in found:
            item = f' ({lo}, {hi}),'
            if len(row) + len(item) > 100:
                lines.append(row)
                row = '   '
            row += item
        lines += [row, ']']
    OUT.write_text('\n'.join(lines) + '\n')


if __name__ == '__main__':
    main()
