#!/usr/bin/env python3
"""Write src/detect/tables.blood: byte classes, Python's character sets, first-pass masks, log constants.

Run with the reference interpreter: .venv-plain/bin/python tools/gen_detect_tables.py [--check]
The Unicode ranges come from the running Python, the log constants from its C library, because
upstream's answers depend on both.
"""
import re
import string
import struct
import sys
from pathlib import Path

from refenv import ROOT

OUT = ROOT / 'src/detect/tables.blood'
AUTH_STOP = ':/?#[]@!$&\'()*+,;='
B64 = string.ascii_letters + string.digits + '+/' + '\\-_' + '='

CLASSES = [
    ('ALNUM', 'ASCII letters and digits.', string.ascii_letters + string.digits),
    ('DIGIT', '`0-9`.', string.digits),
    ('LOWER', '`a-z`.', string.ascii_lowercase),
    ('UPPER', '`A-Z`.', string.ascii_uppercase),
    ('HEX', '`0-9a-fA-F`.', string.hexdigits),
    ('SPACE', "ASCII characters in Python's `\\s`.", '\t\n\v\f\r\x1c\x1d\x1e\x1f '),
    ('B64', "`Base64HighEntropyString`'s charset.", B64),
    ('TOKEN', '`[A-Za-z0-9_-]`.', string.ascii_letters + string.digits + '_-'),
    ('WORD', "ASCII characters in Python's `\\w`.", string.ascii_letters + string.digits + '_'),
    ('AUTH_STOP', 'ASCII characters a Basic Auth user or password cannot hold.', AUTH_STOP + '\t\n\v\f\r\x1c\x1d\x1e\x1f '),
    ('QUOTE', "`KeywordDetector`'s `QUOTE`.", '\'"`'),
    ('CLOSING', "`KeywordDetector`'s `CLOSING`.", ']\'"'),
    ('STEM', 'First bytes of a keyword, including the folds of `s` and `k`.', 'asdpckASDPCK\xc5\xe2'),
]

# First bytes, in UTF-8, of the decimal digits above ASCII.
DIGIT_LEADS = ''.join(sorted({
    chr(chr(c).encode()[0]) for c in range(0x80, 0x110000) if chr(c).isdecimal()
}))

# Every token rule needs one of these three-byte sequences. Bucket n sets bit n. A bucket also takes
# mixtures of its own sequences, so they are grouped to make those rare in source code.
TRIGRAMS = [
    [
        [('sS', 'eE', 'cC'), ('A', 'K', 'C')],
        [('xX', 'oO', 'xX'), ('e', 'y', 'J')],
        [('u', 's', string.digits), ('s', 'q', '0'), ('G', 'R', '1')],
        [('A', '3', 'T'), ('p', 'i', '-')],
        [('A', 'P', '0123456789ABCDEF' + DIGIT_LEADS)],
        [('A', 'S', 'I'), (':', '_', 'a')],
        [('g', 'h', 'pousr')],
        [('g', 'l', 'pdfscrai'), ('g', 'l', 'o')],
    ],
    [
        [('A', 'B', 'I'), ('B', 'E', 'G'), ('A', 'K', 'I'), ('kK', 'eE', 'yY')],
        [('AS', 'CK', string.ascii_lowercase + string.digits)],
        [('k', '_', 'l')],
        [('pP', 'wW', ' "\']=:'), ('pP', 'wW', 'dD')],
        [('u', 'T', 'T'), (':', '/', '/')],
        [('tT', 'oO', 'kK'), ('n', 't', 'K')],
        [('rR', 'aA', 'sS'), ('pP', 'aA', 'sS')],
        [('S', 'G', '.'), ('A', 'C', 'C'), ('T', '3', 'B')],
    ],
]
# The Kelvin sign, which folds to k. Below, \xc5, \xc4 and \xe2 start characters that fold to s, i and k.
KELVIN = ('\xe2', '\x84', '\xaa')
# What the exact matchers look for in long lines: how a name they want can start.
STARTS = {
    'STEMS': [
        [('sS', 'eE', 'cCrR')], [('\xc5', '\xbf', 'eE'), KELVIN], [('kK', 'eE', 'yY')],
        [('aA', 'pP', 'iI\xc4'), ('aA', 'uU', 'tT'), ('aA', 'cC', 'cC')],
        [('dD', 'bB', 'kKpP_\xe2'), ('dD', 'aA', 'tT')], [('pP', 'aA', 'sS\xc5'), ('pP', 'wW', 'dD')],
        [('pP', 'rR', 'iI\xc4'), ('cC', 'lL', 'iI\xc4')], [('cC', 'oO', 'nN')],
    ],
    'NAMES': [
        [('kK', 'eE', 'yY')], [KELVIN], [('pP', 'aA', 'sS\xc5')], [('pP', 'wW', ' "\']=:')], [('pP', 'wW', 'dD')],
        [('tT', 'oO', 'kK\xe2')],
    ],
    'AWS_STARTS': [
        [('aA', 'wW', 'sS\xc5')], [('A', '3', 'T')], [('A', 'B', 'I')], [('A', 'C', 'C')], [('A', 'K', 'I')], [('A', 'S', 'I')],
    ],
    'XOX': [[('xX', 'oO', 'xX')]],
}


def ranges(test):
    found, start = [], None
    for point in range(0x80, 0x110001):
        inside = point < 0x110000 and test(chr(point))
        if inside and start is None:
            start = point
        elif not inside and start is not None:
            found.append((start, point - 1))
            start = None
    return found


def rows(items, per_line):
    return ''.join(
        '    ' + ', '.join(items[i:i + per_line]) + ',\n' for i in range(0, len(items), per_line)
    )


def log_constants():
    """`__log_data` from the C library Python uses: ln2 high and low, polynomials, 128 (1/c, log c)."""
    maps = Path('/proc/self/maps').read_text()
    path = re.search(r'\S*/libm[.-]\S*', maps).group()
    blob = Path(path).read_bytes()
    at = blob.index(struct.pack('<2d', float.fromhex('0x1.62e42fefa3800p-1'), float.fromhex('0x1.ef35793c76730p-45')))
    return struct.unpack_from('<274Q', blob, at)


def nibbles(buckets, position):
    low, high = [0] * 16, [0] * 16
    for bit, options in enumerate(buckets):
        for option in options:
            for char in option[position]:
                low[ord(char) & 15] |= 1 << bit
                high[ord(char) >> 4] |= 1 << bit
    return low, high


def render():
    out = [
        '/// Generated by tools/gen_detect_tables.py. Do not edit.\n',
        'namespace detect_secrets.detect\n\n',
    ]
    table = [0] * 256
    for bit, (name, doc, chars) in enumerate(CLASSES):
        out.append(f'/// {doc}\npriv const {name}: u16 = {1 << bit}\n')
        for char in chars:
            table[ord(char)] |= 1 << bit
    out.append('\n/// The classes above that each byte is in.\npriv const CLASS: [u16; 256] = [\n')
    out.append(rows([str(v) for v in table], 16) + ']\n\n')

    for name, doc, test in [
        ('WORDS', "Characters above ASCII in Python's `\\w`, as first and last pairs.", lambda c: c.isalnum()),
        ('DIGITS', "Characters above ASCII in Python's `\\d`, as first and last pairs.", str.isdecimal),
    ]:
        flat = [f'0x{v:x}' for pair in ranges(test) for v in pair]
        out.append(f'/// {doc}\npriv const {name}: [u32; {len(flat)}] = [\n{rows(flat, 12)}]\n\n')

    constants = log_constants()
    out.append('/// ln 2 in two parts, then the polynomials for `log` away from 1 and near 1.\n')
    out.append(f'priv const LOG_POLY: [u64; 18] = [\n{rows([f"0x{v:016x}" for v in constants[:18]], 4)}]\n\n')
    out.append('/// `1/c` and `log c` for 128 subintervals.\n')
    out.append(f'priv const LOG_TABLE: [u64; 256] = [\n{rows([f"0x{v:016x}" for v in constants[18:274]], 4)}]\n\n')

    out.append('/// For each set of eight buckets and each of three bytes: buckets by low nibble, then by high nibble.\n')
    out.append('/// Each row is there twice, once for each half of a vector.\n')
    out.append('/// The first two sets are for the first pass.\n')
    sets = [*TRIGRAMS, *STARTS.values()]
    out.append(f'priv const TRIGRAMS: [[u8; 32]; {6 * len(sets)}] = [\n')
    for buckets in sets:
        for position in range(3):
            for table in nibbles(buckets, position):
                out.append(f'    [{", ".join(map(str, table * 2))}],\n')
    out.append(']\n')
    for n, name in enumerate(STARTS, len(TRIGRAMS)):
        out.append(f'\n/// The first row for `next_start` to find {name}.\npriv const {name}: u64 = {6 * n}\n')
    return ''.join(out)


def main() -> int:
    text = render()
    if '--check' in sys.argv:
        if OUT.read_text() != text:
            print(f'{OUT} is out of date')
            return 1
        return 0
    OUT.write_text(text)
    return 0


if __name__ == '__main__':
    sys.exit(main())
