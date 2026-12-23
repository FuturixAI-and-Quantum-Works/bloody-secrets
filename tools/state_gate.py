#!/usr/bin/env python3
"""Check `src/state` against the reference: JSON, float repr, collections, baselines, settings.

Run with the reference interpreter: .venv-plain/bin/python tools/state_gate.py [-k PART] [--scale N]
Inputs are made with a fixed seed. Every output byte is compared.
"""
import argparse
import json
import math
import random
import struct
import subprocess
import sys

from refenv import BUILD
from refenv import build
from refenv import CACHE
from refenv import check_reference
from refenv import REF


def run(mode: str, rows) -> list:
    CACHE.mkdir(exist_ok=True)
    path = CACHE / f'state-{mode}.txt'
    path.write_text(''.join(row + '\n' for row in rows))
    result = subprocess.run([BUILD / 'state-probe', mode, path], capture_output=True, text=True)
    if result.returncode:
        sys.exit(f'state-probe {mode} failed ({result.returncode}): {result.stderr[-2000:]}')
    return result.stdout.split('\n')[:-1]


def compare(title: str, inputs, want, got) -> bool:
    bad = [i for i in range(max(len(want), len(got))) if want[i:i + 1] != got[i:i + 1]]
    for i in bad[:5]:
        print(f'FAIL {title} #{i}: {str(inputs[i])[:600]}\n  python {show(want[i:i + 1])}\n  blood  {show(got[i:i + 1])}')
    print(f'{title}: {len(want)} cases, {len(bad)} wrong')
    return not bad


def show(row) -> str:
    try:
        return ascii(' | '.join(bytes.fromhex(part).decode() for part in row[0].split(' ')))[:900]
    except (ValueError, IndexError):
        return ascii(row)[:900]


# JSON

ATOMS = [
    'null', 'true', 'false', '0', '-0', '-1', '12', '1.0', '1.5', '-0.0', '1e5', '1E+16', '1e-7', '1e400',
    '-1e400', '1e-400', '5e-324', '123456789012345678901234567890', 'NaN', 'Infinity', '-Infinity',
    '""', '"a"', '"\\n"', '"\\u00e9"', '"é"', '"\\ud83d\\ude00"', '"😀"', '"\\ud800"', '"\\udc00\\ud800"',
    '"\\ud800\\ud800\\udc00"', '"\\uD800x"', '"\x7f"', '"\\u007f"', '"\\u0000"', '"\\/\\b\\f\\r\\t\\\\\\""',
    '"\U0010ffff"', '"\U0010ffff\U0010ffff"', '"\U0010ffff\U00100001"', '"\U00100001"',
    '"\\udbff\\udfff\\udbff\\udfff\\ud800"', '"\\udbff\\udfff\U00100001"', '"\uffff\ue000"',
    '[]', '{}', '[ ]', '{ }',
]
BROKEN = [
    '', ' ', '-', '+1', '01', '1.', '.5', '1e', '1e+', '1.e5', '-a', '- 1', 'nul', 'nulll', 'True', 'None', '-Inf',
    '-NaN', 'Inf', 'infinity', "'a'", '"', '"a', '"\\', '"\\u', '"\\u12', '"\\u123', '"\\u1234', '"\\u12345',
    '"\\u123g"', '"\\u+123"', '"\\u 123"', '"\\u1_23"', '"\\uD83D\\uDE0"', '"\\uD83D\\uDE0g"', '"\\uD83D\\u"',
    '"\\uD83D\\uDE00', '"\\uD83D\\n"', '"\\x41"', '"\\é"', '"\n"', '"\x00"', '"\x1f"', '"\t"', '\ufeff{}', '\ufeff',
    '[', '[1', '[1,', '[1,]', '[,1]', '[1 2]', '[1}', ']', '{', '{"a"', '{"a":', '{"a":1', '{"a":1,', '{"a":1,}',
    '{,}', '{a:1}', '{1:1}', '{"a" 1}', '{"a":1 "b":2}', '{"a":1]', '1 2', '{} {}', '1\x0b', '1\xa0', '\x0c1',
    '/*c*/1', '1//', '"\\u12é4"', '"\\ud800\\udc00é', '"\\ud800\\udc0é"', '"é\\q"', '"é', '["é",]', '1' * 4300,
    '1' * 4301, '-' + '1' * 4300, '-' + '1' * 4301, '[' + '1' * 4301 + ',', '1' * 5000 + '.0', '0.' + '3' * 5000,
    '[' * 9997 + ']' * 9997, '[' * 9998 + ']' * 9998, '{"a":' * 9997 + '1' + '}' * 9997, '{"a":' * 9998, '[' * 200000,
]
SPACE = ['', '', '', '', ' ', '\n', '\t', '\r\n', '  ']


def random_json(rng, depth=0) -> str:
    def gap():
        return rng.choice(SPACE)

    pick = rng.random()
    if depth > 4 or pick < 0.45:
        return rng.choice(ATOMS) if rng.random() < 0.8 else random_number(rng)
    if pick < 0.7:
        items = [random_json(rng, depth + 1) for _ in range(rng.randrange(5))]
        return '[' + gap() + ','.join(gap() + item + gap() for item in items) + ']'
    # Few names, so keys repeat; sometimes many, so a dict grows past the small-index size.
    size = rng.randrange(5) if rng.random() < 0.97 else rng.randrange(20, 80)
    names = ['"a"', '"b"', '"B"', '"é"', '"\\u0061"', '""', '"\\ud800"', '"\ue000"', '"\U0001f511"', '"\uffff"']
    keys = [rng.choice(names) if size < 20 else f'"k{rng.randrange(60)}"' for _ in range(size)]
    return '{' + gap() + ','.join(
        f'{gap()}{key}{gap()}:{gap()}{random_json(rng, depth + 1)}{gap()}' for key in keys
    ) + '}'


def random_number(rng) -> str:
    digits = ''.join(rng.choice('0123456789') for _ in range(rng.choice([1, 3, 17, 18, 19, 20, 40, 400])))
    return (
        rng.choice(['', '-']) + (digits.lstrip('0') or '0')
        + rng.choice(['', '', '.' + digits[::-1]])
        + rng.choice(['', '', f'{rng.choice("eE")}{rng.choice(["", "+", "-"])}{rng.randrange(0, 420)}'])
    )


def mutate(rng, text: str) -> str:
    text = list(text)
    for _ in range(rng.randrange(1, 4)):
        at = rng.randrange(len(text) + 1)
        action = rng.randrange(4)
        if action == 0:
            del text[at:at + rng.randrange(1, 4)]
        elif action == 1:
            text.insert(at, rng.choice('{}[]",:\\u0123dD8.eE+- \n\x00\x1f\x0b\xa0é😀'))
        elif action == 2 and at < len(text):
            text[at] = rng.choice('{}[]",:\\u0eE-9f \n\x01')
        else:
            text = text[:at]
    return ''.join(text)


def python_json(text: str) -> str:
    try:
        value = json.loads(text)
    except json.JSONDecodeError as e:
        return f'BadKind.Syntax {len(text[:e.pos].encode())}'
    except ValueError:
        return 'BadKind.TooManyDigits'
    except RecursionError:
        return 'BadKind.TooDeep'
    try:
        both = json.dumps(value, indent=2), json.dumps(value, indent=4, sort_keys=True)
    except RecursionError:
        return 'deep'
    return ' '.join(text.encode().hex() for text in both)


def check_json(scale: int) -> bool:
    rng = random.Random(2)
    texts = ATOMS + BROKEN + [f'[{a},{b}]' for a in ATOMS for b in ATOMS]
    texts += [p.read_text() for p in (REF / '.secrets.baseline', REF / 'test_data/baseline.file')]
    for _ in range(200_000 * scale):
        text = random_json(rng)
        texts.append(text if rng.random() < 0.5 else mutate(rng, text))
    want, got = [python_json(t) for t in texts], run('json', [t.encode().hex() for t in texts])
    for i, row in enumerate(want):
        if row in ('BadKind.TooManyDigits', 'BadKind.TooDeep') and i < len(got):
            got[i] = got[i].split(' ')[0]
    print(f'  {sum(row.startswith("BadKind") for row in want)} of them refused by json.loads')
    return compare('json', texts, want, got)


def check_float(scale: int) -> bool:
    rng = random.Random(3)
    values = [0.0, -0.0, math.inf, -math.inf, math.nan, 5e-324, 1.7976931348623157e308, 2.2250738585072014e-308]
    values += [float(f'{sign}{d}e{e}') for sign in ('', '-') for d in (1, 1.5, 9.999999999999999) for e in range(-330, 309)]
    values += [2.0 ** e for e in range(-1074, 1024)]
    values += [math.nextafter(v, t) for v in values[8:] for t in (0, math.inf)]
    values += [round(rng.uniform(0, 8), rng.randrange(1, 18)) for _ in range(200_000 * scale)]
    values += [rng.randrange(10 ** rng.randrange(1, 20)) / 10 ** rng.randrange(0, 20) for _ in range(200_000 * scale)]
    values += [struct.unpack('>d', rng.randbytes(8))[0] for _ in range(1_000_000 * scale)]
    want = [repr(v) for v in values]
    return compare('float repr', want, want, run('float', [struct.pack('>d', v).hex() for v in values]))


PARTS = {'json': check_json, 'float': check_float}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('-k', choices=PARTS, help='check one part')
    parser.add_argument('--scale', type=int, default=1, help='multiply the number of random cases')
    args = parser.parse_args()
    check_reference()
    build('detect_secrets.state_probe.main', 'state-probe')
    results = [check(args.scale) for name, check in PARTS.items() if args.k in (None, name)]
    return 0 if all(results) else 1


if __name__ == '__main__':
    sys.exit(main())
