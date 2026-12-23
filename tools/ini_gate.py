#!/usr/bin/env python3
"""Check that `detect_secrets.transform.ini.transform` answers exactly like `_parse_file`.

Run with the reference interpreter: .venv-extras/bin/python tools/ini_gate.py [--random N] [--seed N]
Texts come from both repositories, the machine's own configuration files, upstream's test inputs,
hand-made edge cases and a seeded generator. Each one runs with and without `add_header`.
`--bench` only prints the port's throughput on the Django tree.
"""
import argparse
import ast
import configparser
import io
import multiprocessing
import os
import random
import struct
import subprocess
import sys
import textwrap
from collections import Counter
from pathlib import Path

from refenv import BUILD
from refenv import build
from refenv import CACHE
from refenv import check_reference
from refenv import REF

from detect_secrets.transformers.config import _parse_file

SUFFIXES = {
    '.ini', '.cfg', '.conf', '.env', '.properties', '.toml', '.desktop', '.service', '.timer', '.socket',
}
PRAGMA = 'pragma: allowlist nextline secret'
SPACES = [
    ' ', '  ', '    ', '\t', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\x1f', '\x85', '\xa0', '\u1680',
    '\u2000', '\u200a', '\u2028', '\u2029', '\u202f', '\u205f', '\u3000',
]
# Close to a space in UTF-8 or in name, but not one for `str.isspace`.
NOT_SPACES = [
    '\u200b', '\ufeff', '\u180e', '\u2060', '\x00', '\x08', '\x0e', '\x1b', '\x7f', '\x84', '\x86', '\u200c',
    '\u2027', '\u202a', '\u202e', '\u2030', '\u205e', '\u2060', '\u3001', '\u1681', '\u1640', '\xa1', '\U0001f511',
]

EDGE = [
    '', '\n', ' ', '\n\n\n', '#', '# c\n', ';', '[a]', '[a]\n', '[]', '[]]', '[]]\nk = v', '[ ]\nk = v', '[a', 'a]',
    '[a]b\nk=v', '[a] ]x\nk=v', '[a]\n[a]', '[a]\nk=v\n[a]\nk2=v', '[DEFAULT]', '[DEFAULT]\nk = v',
    '[DEFAULT]\nk = v\n[a]', '[DEFAULT]\nk = v\n[a]\nk = v', '[DEFAULT]\nk = v\n[a]\nj = w\n[DEFAULT]\nl = x',
    '[DEFAULT]\nk = v\n[DEFAULT]\nk = v\n[a]', '[DEFAULT]\nk = 1\n[DEFAULT]\nj = 2\n[a]\nk = 1\n[b]\nj = 2\nk = 1',
    '[DEFAULT ]\nk = v', '[global]\nk = v', '[a\n]', 'k = v\n[global]', '[a]\n = v', '[a]\n: v', '[a]\nk',
    '[a]\nk = v\nj', '[a]\nk = v\n  j', '[a]\nk = v\n  j = w\nl = x', '  [a]\n  k = v\n    more\n  j = w',
    '  [a]\nk = v\n  more', '[a]\n    k = v\n  j = w\n      more\n  l = x', '[a]\nk =\n  v', '[a]\nk =\n\n\n  v\n\n  w\n',
    '[a]\nk = v\n# c\n  more\n; c\n  again\n\n\n  last\n', '[a]\nk = v\n\n[b]\nk = v', '[a]\nk = v\n  [b]\nj = w',
    '[a]\nk = v\nk = v', '[a]\nk = v\nK = v', '[a]\nk = v\nk : v', '[a]\nk\t= v\nj = w', '[a]\nk =\tv\nj = w',
    '[a]\nk = = v', '[a]\nk = :', '[a]\nk = ===', '[a]\nk === ==', '[a]\nk =', '[a]\nk = \nj = w', '[a]\nk:=:v',
    '[a]\nk = "', "[a]\nk = '", '[a]\nk = ""', '[a]\nk = "a', '[a]\nk = "a\'', '[a]\nk = "a"b"', '[a]\nk = \\"',
    '[a]\nk = ""\n  "x"\n  \'y\'', '[a]\nk = v # c', '[a]\nk = # c', '[a]\nk = v\n  k = v\nj = w', '[a]\nk k = v',
    '[a]\nkk = v\nk = v', '[a]\nk = vv\n[b]\nk = v', '[a]\nx = k = v\nk = v', '[a]\n\nk.*+?()[]{}|^$\\ -&~ = .*',
    f'[a]\n# {PRAGMA}\nk = v', f'# {PRAGMA}\n[a]\n#{PRAGMA}\nk = v\n;  {PRAGMA} x\n', f'[a]\nk = v\n  # {PRAGMA}\n  w',
    f'[a]\nk = # {PRAGMA}', f'[a]\nk = x\x0b# {PRAGMA}\n', f'[a]\nk = x\x0b \t# {PRAGMA}\n  w', f'[a]\n# {PRAGMA}\n[b]',
    '[a]\n# pragma:allowlist-nextline-secret\nk = v', '[a]\n#\tpragma: allowlist nextline secret\nk = v',
    '[a]\n# pragma:  allowlist nextline secret\nk = v', '[a]\n# pragma: allowlist nextline secre\nk = v',
    '[a]\n# pragma: whitelist nextline secret\nk = v', '[a]\n# pragma: allowlist secret\nk = v',
    '[a]\nk = %', '[a]\nk = %%', '[a]\nk = %%%', '[a]\nk = 100%\n', '[a]\nk = %(', '[a]\nk = %()s', '[a]\nk = %(j)',
    '[a]\nk = %(j)d', '[a]\nk = %(j)s', '[a]\nk = %(j)s\nj = w', '[a]\nk = %(k)s', '[a]\nk = v%(j)s\nj =',
    '[a]\nk = %(j)s\nj =\nl = x', '[a]\nk = %(j)s w\nj =', '[a]\nk = w %(j)s\nj =\nl = x', '[a]\nk = %%(j)s',
    '[a]\nk = %(j)s\nj = x\n  y\n\n  z\nl = m', '[a]\nk = v\n# 50%\n  w\nj = x', '[a]\nk = %(j\n  )s\nj = x',
    '[a]\nk = %(j\n)s = x\nj = x', '[a]\nk = %(j)s\x0b%(j)s\nj = "x"', '[a]\nk = %(j)s\x0bz\nj =\nl = 1',
    '[DEFAULT]\nk = %(j)s\nj = 1\n[a]\nj = 2\n[b]\nk = 3', '[DEFAULT]\nk = %(j)s\n[a]\nj = 2',
    '[DEFAULT]\nk = v\n[a]\nk = %(j)s\nj = %%(x)s\n[b]\nk = 100%', '[a]\nk = v\n[b]\nq = %(k)s',
    '[a]\nk:x\n[DEFAULT]\nk: :x\nj = w', '[DEFAULT]\nk = 1\n[a]\nk = 2\n[b]\nk = 2\n[c]\nk = 2',
    '[a]\nk = v\\\n  w', '\ufeff[a]\nk = v', '[a]\nk = v\n\xa0w', '[a]\nk = v\n\u3000\u3000w\n  x',
    '[a]\n\u3000k = v\n  w\n x', '[a]\n\xa0k = v\n w', '[a]\nk = v\x0bw\x0c\x1cx\x85y\u2028z', '[a]\nk\x85= v\nj = w',
    '[a]\nk\x1c =\x1c v\nj = w', '[a]\nk = a\x0b\x0bb', '[a]\nk = a\x0b \x0bb', '[a]\x0b\nk = v', '[a]\n\x0b\nk = v\x0b',
    '[a]\nk = \u200b', '[a]\n\u200b', '[a]\n\u200b = v',
    '[a]\n' + ''.join(f'k{i} = %(k{i + 1})s\n' for i in range(9)) + 'k9 = v',
    '[a]\n' + ''.join(f'k{i} = %(k{i + 1})s\n' for i in range(10)) + 'k10 = %%',
    '[a]\n' + ''.join(f'k{i} = %(k{i + 1})s\n' for i in range(10)) + 'k10 = v\n# 5%\n  w',
    '[a]\n' + ''.join(f'k{i} = %(k{i + 1})s\n' for i in range(9)) + 'k9 = 5%%\nj = v',
    '[a]\n' + ''.join(f'k{i} = %(k{i + 1})s%(k{i + 1})s\n' for i in range(9)) + 'k9 = v',
    ''.join(f'[s{i}]\nk = {i}\n' for i in range(100)), ''.join(f'[s{i}]\nk = {i}\n' for i in range(100)) + '[s7]',
    '[a]\n' + ''.join(f'k{i} = {i}\n' for i in range(300)),
    '[a]\n' + ''.join(f'k{i} = {i}\n' for i in range(300)) + 'k11 = x',
    '[DEFAULT]\n' + ''.join(f'k{i} = {i}\n' for i in range(40)) + '[a]\n' + ''.join(f'k{i} = {i}\n' for i in range(20, 60)),
    '[a]\nk = ' + '=' * 3000 + 'v\n', '[a]\nk = ' + '= ' * 3000 + '\n', '[a]\n' + 'k' * 5000 + ' = ' + 'v"' * 5000,
]


def reference(case):
    """What the port must answer, in the probe's format, or the name of an escaped exception."""
    text, add_header = case
    try:
        lines = [line.encode() for line in _parse_file(io.StringIO(text), add_header=add_header)]
    except configparser.Error:
        return b'\0\0\0\0\0'
    except Exception as error:
        return f'{type(error).__name__}: {error}'
    return b'\1' + struct.pack('<I', len(lines)) + b''.join(struct.pack('<I', len(x)) + x for x in lines)


def read(path):
    try:
        with open(path, encoding='utf-8') as file:
            return file.read()
    except (OSError, UnicodeDecodeError):
        return None


def tree(root, suffixes=None):
    """The text of every UTF-8 file below `root`."""
    found = []
    for folder, folders, names in os.walk(root):
        folders[:] = sorted(f for f in folders if f != '.git')
        for name in sorted(names):
            path = Path(folder, name)
            if suffixes and path.suffix not in suffixes and name not in suffixes:
                continue
            if path.is_file() and (text := read(path)) is not None:
                found.append(text)
    return found


def upstream_inputs():
    """Every string with a line break in upstream's tests, as written and the way its tests trim it."""
    found = {}
    for path in sorted((REF / 'tests').rglob('*.py')):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and '\n' in node.value:
                text = textwrap.dedent(node.value)
                for variant in (node.value, text, text[1:-1], text.strip()):
                    found[variant.replace('\r\n', '\n').replace('\r', '\n')] = None
    return list(found)


class Maker:
    """Random INI-like documents, small enough that keys, sections and references often meet."""
    KEYS = ['k', 'j', 'key', 'key2', 'a b', 'K', 'x.y', 'password', '\u00e9', 'k[0]', '[k', '"q"', 'k\u3000k', 'e']
    SECTIONS = ['a', 'b', 'c', 'DEFAULT', 'DEFAULT', 'global', 'default', ' a', ']', 'a]b', '\u00e9']
    WORDS = [
        'v', 'w', 'secret', '"', "'", '"q"', "'q'", '"a"b"', '\\', '\\"', '=', ':', '= x', ':y', '#', '; c', '%%',
        'k = v', 'j=', 'http://h:1/p?q=1', '\u00e9\u00e8', '[x]', '# ' + PRAGMA, '#' + PRAGMA, '-', '0',
    ]

    def __init__(self, rng):
        self.rng = rng

    def space(self, often=0.5, odd=0.08):
        if self.rng.random() > often:
            return ''
        return self.rng.choice(SPACES if self.rng.random() < odd else [' ', ' ', '  ', '\t'])

    def value(self):
        rng, parts = self.rng, []
        for _ in range(rng.choice([0, 1, 1, 1, 1, 2, 3])):
            roll = rng.random()
            if roll < self.percent:
                form = rng.choice(['%({})s'] * 12 + ['%({})', '%({}', '%{}', '%({})d', '%%({})s', '%(({})s'])
                parts.append(form.format(rng.choice(self.KEYS)))
            elif roll < 0.86:
                parts.append(rng.choice(self.WORDS))
            elif roll < 0.97:
                parts.append(''.join(rng.choice('abcXYZ019_-+/') for _ in range(rng.randint(1, 20))))
            else:
                parts.append(rng.choice(SPACES + NOT_SPACES))
        return self.space(0.3).join(parts)

    def document(self):
        rng = self.rng
        self.percent = rng.choice([0, 0, 0, 0.1, 0.3])
        odd = rng.choice([0, 0, 0.05, 0.3])
        noise = rng.choice([0, 0, 0, 0.03])
        lines, used, sections = [], set(), set()
        if rng.random() < 0.85:
            lines.append('[a]')
            sections.add('a')
        for _ in range(rng.randint(0, rng.choice([4, 10, 30]))):
            roll = rng.random()
            if roll < 0.10:
                lines.append(self.space(0.3, odd))
            elif roll < 0.20:
                lines.append(self.space(0.3, odd) + rng.choice('#;') + self.space(0.5, odd) + rng.choice([
                    PRAGMA, PRAGMA, PRAGMA + ' x', PRAGMA.replace(' ', '-'), PRAGMA.replace(': ', ':'),
                    PRAGMA[:-1], 'pragma: allowlist secret', 'comment', 'k = v', '50%', '',
                ]))
            elif roll < 0.30:
                name = rng.choice(self.SECTIONS)
                if name in sections and name != 'DEFAULT' and rng.random() < 0.9:
                    continue
                sections.add(name)
                used = set()
                lines.append(self.space(0.1, odd) + f'[{name}]' + rng.choice(['', '', '', ' ', 'x', ' # c']))
            elif roll < 0.48:
                lines.append(rng.choice([' ', '  ', '    ', '\t', self.space(1, odd)]) + self.value())
            elif roll < 0.48 + noise:
                lines.append(rng.choice(['word', '[]', '= v', ': v', '[x', ']', rng.choice(NOT_SPACES)]))
            else:
                key = rng.choice(self.KEYS) if rng.random() < 0.7 else f'n{rng.randint(0, 99)}'
                if key in used and rng.random() < 0.95:
                    continue
                used.add(key)
                lines.append(
                    self.space(0.08, odd) + key + self.space(0.6, odd) + rng.choice('===:') + self.space(0.6, odd)
                    + self.value() + self.space(0.05, odd),
                )
        return '\n'.join(lines) + rng.choice(['', '\n', '\n\n'])

    def mutate(self, text):
        """A few small edits to an existing text."""
        rng = self.rng
        lines = text.split('\n')
        if len(lines) > 40:
            start = rng.randrange(len(lines) - 30)
            lines = lines[start:start + rng.randint(5, 30)]
            if rng.random() < 0.8:
                lines.insert(0, '[top]')
        for _ in range(rng.randint(0, 4)):
            i = rng.randrange(len(lines))
            line = lines[i]
            at = rng.randint(0, len(line))
            roll = rng.random()
            if roll < 0.25:
                insert = rng.choice(SPACES + NOT_SPACES + list('=:#;[]%"\'') + ['%(', ')s', '%%', '\n', '\n  '])
                lines[i] = line[:at] + insert + line[at:]
            elif roll < 0.40:
                lines[i] = line[:at] + line[at + rng.randint(1, 4):]
            elif roll < 0.55:
                lines[i] = rng.choice(SPACES) + line
            elif roll < 0.70:
                lines.insert(rng.randint(0, len(lines)), line)
            elif roll < 0.80:
                lines.insert(i, rng.choice('#;') + ' ' + PRAGMA)
            elif roll < 0.90:
                lines[i] = '[DEFAULT]'
            elif len(lines) > 1:
                del lines[i]
        return '\n'.join(lines).replace('\r', '')


def write_cases(path, cases):
    with open(path, 'wb') as file:
        for text, add_header in cases:
            data = text.encode()
            file.write(struct.pack('<BI', add_header, len(data)) + data)


def split_answers(data):
    at = 0
    while at < len(data):
        start, count = at, struct.unpack_from('<I', data, at + 1)[0]
        at += 5
        for _ in range(count):
            at += 4 + struct.unpack_from('<I', data, at)[0]
        yield data[start:at]


def show(answer):
    if isinstance(answer, str):
        return answer
    if not answer[0]:
        return 'refused'
    lines, at = [], 5
    while at < len(answer):
        size = struct.unpack_from('<I', answer, at)[0]
        lines.append(answer[at + 4:at + 4 + size].decode(errors='replace'))
        at += 4 + size
    return repr(lines[:12])


def compare(title, texts, pool):
    """`texts` may repeat; each one is checked once."""
    texts = list(dict.fromkeys(texts))
    cases = [(text, header) for text in texts for header in (False, True)]
    wanted = pool.map(reference, cases, chunksize=64)
    case_file, answer_file = CACHE / 'ini-cases.bin', CACHE / 'ini-answers.bin'
    write_cases(case_file, cases)
    subprocess.run([BUILD / 'ini-probe', 'run', case_file, answer_file], check=True)
    actual = list(split_answers(answer_file.read_bytes()))
    if len(actual) != len(cases):
        sys.exit(f'{title}: {len(actual)} answers for {len(cases)} cases')
    count = Counter()
    for (text, header), want, got in zip(cases, wanted, actual):
        if isinstance(want, str):
            count['crashed'] += 1
            print(f'CRASH in the reference, add_header={header}: {want}\n  {text[:300]!r}')
        elif want == got:
            count['refused' if not want[0] else 'with lines' if len(want) > 5 else 'empty'] += 1
        else:
            count['wrong'] += 1
            if count['wrong'] <= 5:
                print(f'WRONG, add_header={header}: {text[:600]!r}\n  want {show(want)}\n  got  {show(got)}')
    print(
        f"{title}: {len(texts)} texts, {len(cases)} cases, {count['wrong']} wrong; the reference refused "
        f"{count['refused']}, gave lines for {count['with lines']}, nothing for {count['empty']}, "
        f"crashed on {count['crashed']}", flush=True,
    )
    return not count['wrong'] and not count['crashed']


def bench(texts):
    size = sum(len(text.encode()) for text in texts)
    for header in (False, True):
        write_cases(CACHE / 'ini-cases.bin', [(text, header) for text in texts])
        result = subprocess.run(
            [BUILD / 'ini-probe', 'bench', CACHE / 'ini-cases.bin', '30'], check=True, capture_output=True, text=True,
        )
        rounds = [[int(n) for n in row.split()] for row in result.stderr.split('\n') if row]
        best = min(spent for _, _, spent in rounds)
        print(
            f'django, add_header={header}: {len(texts)} files, {size / 1e6:.1f} MB, {rounds[0][1]} accepted, '
            f'best of {len(rounds)}: {best / 1e6:.3f} ms, {best / len(texts):.0f} ns a file',
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--random', type=int, default=400_000, help='how many random texts, before dropping repeats')
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--bench', action='store_true', help='only measure the port')
    args = parser.parse_args()
    check_reference()
    build('detect_secrets.ini_probe.main', 'ini-probe')
    django = tree(CACHE / 'corpus/django')
    if args.bench:
        bench(django)
        return 0

    system = [*tree('/usr', SUFFIXES), *tree('/etc', SUFFIXES)]
    inputs = upstream_inputs()
    seeds = [text for text in [*EDGE, *inputs, *system] if len(text) < 20_000]
    make = Maker(random.Random(args.seed))
    with multiprocessing.Pool(8) as pool:
        ok = [
            compare('edge cases', EDGE, pool),
            compare('upstream test inputs', inputs, pool),
            compare('detect-secrets', tree(REF), pool),
            compare('django', django, pool),
            compare('/usr and /etc', system, pool),
        ]
        left, batch = args.random, 0
        while left > 0:
            size = min(left, 50_000)
            texts = [make.document() if i % 3 else make.mutate(make.rng.choice(seeds)) for i in range(size)]
            batch += 1
            ok.append(compare(f'random {batch}', texts, pool))
            left -= size
    bench(django)
    return 0 if all(ok) else 1


if __name__ == '__main__':
    sys.exit(main())
