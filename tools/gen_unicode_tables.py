#!/usr/bin/env python3
"""Write src/audit/unicode.blood: what Python 3.12 needs to lowercase text, besides Blood's own table.

    .venv-plain/bin/python tools/gen_unicode_tables.py
"""
import sys
import unicodedata
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / 'src/audit/unicode.blood'
SIGMA, FINAL = '\u03a3', '\u03c2'


def is_cased(c: str) -> bool:
    return (' ' + c + SIGMA).lower().endswith(FINAL)


def is_ignorable(c: str) -> bool:
    return ('A' + c + SIGMA).lower().endswith(FINAL) and not is_cased(c)


def is_unassigned(c: str) -> bool:
    return unicodedata.category(c) == 'Cn'


TABLES = [
    ('CASED', 'Cased characters that are not in `IGNORABLE`.', is_cased),
    ('IGNORABLE', 'Characters that Unicode calls case-ignorable.', is_ignorable),
    ('UNASSIGNED', 'What Unicode 15.0 has no character for. Blood knows newer letters.', is_unassigned),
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
        '/// Character classes of Python 3.12. Written by tools/gen_unicode_tables.py; do not edit.',
        'namespace detect_secrets.audit',
    ]
    for name, doc, keep in TABLES:
        found = ranges(keep)
        lines += ['', f'/// {doc}', f'const {name}: [(u32, u32); {len(found)}] = [']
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
