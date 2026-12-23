#!/usr/bin/env python3
"""Check `src/state` against the reference: JSON, float repr, collections, baselines, settings.

Run with both reference interpreters, which have different filters:
    .venv-plain/bin/python tools/state_gate.py [-k PART] [--scale N]
    .venv-extras/bin/python tools/state_gate.py -k baseline
    .venv-extras/bin/python tools/state_gate.py -k options
Inputs are made with a fixed seed. Every output byte is compared.
"""
import argparse
import copy
import json
import math
import os
import random
import struct
import subprocess
import sys
from collections import Counter
from hashlib import sha1

from detect_secrets import settings
from detect_secrets.core import baseline
from detect_secrets.core.log import log
from detect_secrets.core.plugins.util import get_mapping_from_secret_type_to_class
from detect_secrets.core.secrets_collection import SecretsCollection
from detect_secrets.core.usage import ParserBuilder
from detect_secrets.filters import gibberish
from detect_secrets.filters import wordlist
from refenv import BUILD
from refenv import build
from refenv import CACHE
from refenv import check_reference
from refenv import REF

PROFILE = 'extras' if wordlist.is_feature_enabled() else 'plain'
WORD_LIST = 'detect_secrets.filters.wordlist.should_exclude_secret'
GIBBERISH = 'detect_secrets.filters.gibberish.should_exclude_secret'
MODEL = 'detect_secrets/filters/gibberish/rfc.model'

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
        w, g = (show(rows[i]) if i < len(rows) else '(nothing)' for rows in (want, got))
        at = next((n for n, (x, y) in enumerate(zip(w, g)) if x != y), min(len(w), len(g)))
        from_ = max(at - 150, 0)
        print(f'FAIL {title} #{i}: {ascii(inputs[i])[:300]}\n  python {w[from_:at + 80]}\n  blood  {g[from_:at + 80]}')
    print(f'{title}: {len(want)} cases, {len(bad)} wrong')
    return not bad


def show(row: str) -> str:
    """Hex fields decoded, the others as they are."""
    fields = []
    for field in row.split(' '):
        try:
            fields.append(bytes.fromhex(field).decode())
        except ValueError:
            fields.append(field)
    return ascii(' | '.join(fields))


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


# Baselines

NAMES = ['AWSKeyDetector', 'Base64HighEntropyString', 'HexHighEntropyString', 'KeywordDetector', 'SlackDetector']
FILTERS = [
    'detect_secrets.filters.common.is_baseline_file', 'detect_secrets.filters.common.is_invalid_file',
    'detect_secrets.filters.heuristic.is_non_text_file', 'detect_secrets.filters.heuristic.is_lock_file',
    'detect_secrets.filters.heuristic.IS_LOCK_FILE', 'Zz.filter', 'zZ.\u0130\u00c9filter', 'zz.filter',
    'detect_secrets.filters.regex.should_exclude_line', WORD_LIST, GIBBERISH,
]
VERSIONS = [
    '0.9.0', '0.11.9', '0.12.0', '0.12.7', '0.13.1', '0.14.3', '1.0.0', '1.0.3', '1.1.0', '1.2.0', '1.4.0', '1.5.0', '1.5.1',
    '1.10.0', '2.0.0',
]
ODD_VERSIONS = [
    '', '1', '1.2', '1.2.3.4', '1.x.0', '1..0', '1.5.0rc1', 'v1.0.0', ' 1.0 . 1', '+1.0.0', '-1.0.0', '1.-1.0', '01.05.00',
    '1_0.0.0', '1.0_.0', '1.0__1.0', '\u0661.\u0660.0', '1.0.0\n', '1.0.\x1c0', '1.0.\x1c\u0660', '1.0.0\xa0', '\u00b2.0.0',
    '0.0.' + '9' * 4300, '0.0.' + '9' * 4301, '\ud8000.1.2', '1.0.- 1', '1.0.', None, 1, 1.5, True, [], ['1', '0', '0'], {},
]
ODD = [None, True, False, 0, 1, -1, 3, 2.5, 0.0, '', 'x', 'a\\b', '\ud800', [], ['x'], [[]], [{}], [None], {}, {'a': 1}, 10 ** 30]


def random_secret(rng, name):
    item = {
        'type': rng.choice(['AWS Access Key', 'Secret Keyword', 'Slack Token', '\uffff', '\U0001f511']),
        'filename': name,
        'hashed_secret': rng.choice(['0', '1', '2', '\ue000', '\U00010000']) * rng.choice([1, 40]),
    }
    if name.startswith('o'):    # Filed under another name, as with `-C`.
        item['filename'] = 'root/' + name
    if rng.random() < 0.8:
        item['is_verified'] = rng.random() < 0.3
    if rng.random() < 0.8:
        item['line_number'] = rng.choice([0, 1, 2, 3, 10, 2 ** 40])
    if rng.random() < 0.3:
        item['is_secret'] = rng.choice([True, False, None])
    return item


def random_results(rng):
    names = ['a.py', 'b.py', 'a\\b', 'a/b', 'other', 'A', '\ue000', '\U0001f511', '\udce9.py', 'empty']
    size = 60 if rng.random() < 0.05 else 5
    results = {}
    for name in rng.sample(names, rng.randrange(6)):
        results[name] = [random_secret(rng, name) for _ in range(rng.randrange(size))]
        if size > 5:
            for item in results[name]:
                item['hashed_secret'] = f'{rng.randrange(50):040x}'
    return results


def random_baseline(rng):
    version = rng.choice(VERSIONS)
    major, minor, _ = map(int, version.split('.'))
    out = {'generated_at': '2020-01-01T00:00:00Z', 'version': version}
    plugins = [{'name': name} for name in rng.sample(NAMES, rng.randrange(len(NAMES) + 1))]
    for plugin in plugins:
        if 'Entropy' in plugin['name'] and (major == 0 or rng.random() < 0.8):
            key = 'limit' if major else 'hex_limit' if plugin['name'].startswith('Hex') else 'base64_limit'
            plugin[key] = rng.choice([4.5, 3, 3.0, 0, 8, 4.25])
        if plugin['name'] == 'KeywordDetector' and rng.random() < 0.7:
            plugin['keyword_exclude'] = rng.choice([None, '', 'x+', '\u00e9'])
        if rng.random() < 0.05:
            plugin['path'] = 'file:///nowhere.py'
    if major:
        filters = []
        for path in rng.sample(FILTERS, rng.randrange(7)):
            item = {'path': path}
            if path == WORD_LIST:
                item.update(min_length=rng.choice([3, 5]), file_name='test_data/word_list.txt', file_hash='old')
            elif path == GIBBERISH:
                item['limit'] = rng.choice([3.7, 4])
                if rng.random() < 0.6:
                    item.update(model=rng.choice([None, '', MODEL, 'nope.model']), file_hash='old')
            elif rng.random() < 0.3:
                item.update(pattern=['x'], filename='y')
            filters.append(dict(rng.sample(list(item.items()), len(item))))
        out['filters_used'] = filters
    else:
        if minor < 12:
            out['exclude_regex'] = rng.choice(['', 'x', None])
        else:
            out['exclude'] = rng.choice([{'files': 'x', 'lines': None}, {'files': None, 'lines': 'y'}, {}, None,
                                         {'files': 'a', 'lines': 'b'}])
            out['word_list'] = rng.choice([{'file': None, 'hash': None}, {}, None,
                                           {'file': 'test_data/word_list.txt', 'hash': 'h'}])
        if rng.random() < 0.05:
            out['custom_plugin_paths'] = rng.choice([[], ['nope.py'], None, ''])
    out['plugins_used'] = plugins
    out['results'] = random_results(rng)
    for key in list(out):
        if rng.random() < 0.02:
            del out[key]
    return dict(rng.sample(list(out.items()), len(out))) if rng.random() < 0.5 else out


def mutate_tree(rng, value):
    """Change one random place in `value`."""
    spots, stack = [], [value]
    while stack:
        node = stack.pop()
        keys = list(node) if isinstance(node, dict) else range(len(node)) if isinstance(node, list) else ()
        for key in keys:
            spots.append((node, key))
            stack.append(node[key])
    if not spots:
        return
    node, key = rng.choice(spots)
    action = rng.random()
    if action < 0.3:
        del node[key]
    elif action < 0.8:
        node[key] = copy.deepcopy(rng.choice(ODD))
    elif isinstance(node, dict):
        node[rng.choice(['name', 'path', 'limit', 'extra', 'type', 'filename', 'is_secret', 'line_number'])] = node[key]
    else:
        node.append(copy.deepcopy(node[key]))


def open_path(name, *args):
    """`open`, but a mutated name such as 1 must not close this script's own stdout."""
    if isinstance(name, int):
        raise OSError('a file descriptor')
    return open(name, *args)


def reset_settings():
    settings.get_settings.cache_clear()
    settings.get_plugins.cache_clear()
    settings.get_filters.cache_clear()
    gibberish.get_model.cache_clear()
    wordlist.get_automaton.cache_clear()


def hexed(value, sort_keys=False) -> str:
    return json.dumps(value, indent=2, sort_keys=sort_keys).encode().hex()


def python_settings():
    now = settings.get_settings()
    filters = {
        path: {key: value for key, value in config.items() if key != 'path'} for path, config in now.filters.items()
    }
    return hexed(now.plugins), hexed(filters, True)


def python_baseline(text: str, filename: str) -> list:
    reset_settings()
    row = []
    try:
        data = json.loads(text)
        version = data['version']
        secrets = baseline.load(data, filename=filename)
        parts = [version.encode('utf-8', 'surrogatepass').hex(), *python_settings()]
        try:
            full = baseline.format_for_output(secrets)
            full['generated_at'] = 'now'
            saved = settings.get_settings().json()
            settings.get_settings.cache_clear()
            settings.get_plugins.cache_clear()
            child = settings.configure_settings_from_baseline(saved)
            workers = python_settings()
            settings.get_plugins.cache_clear()
            parts += [hexed(full), workers[1], hexed({name: child.plugins[name] for name in child.plugins})]
            try:
                parts.append(hexed(baseline.format_for_output(secrets, is_slim_mode=True)))
            except KeyError:
                parts.append('-')
        except Exception as e:      # The plugins are not valid, which is for `Detectors.new` to say.
            parts += [f'plugins:{type(e).__name__}']
        for items in secrets.data.values():
            # Two secrets that differ only in `filename`, which no sort key covers.
            if len({(s.line_number, s.secret_hash, s.type) for s in items}) < len(items):
                parts = ['unordered']
        row.append(' '.join(parts))
    except Exception as e:
        row.append(f'!{type(e).__name__}')
    for renew in (False, True):
        try:
            data = json.loads(text)
            if renew:
                data['results'] = {}
            row.append((json.dumps(baseline.upgrade(data), indent=2) + '\n').encode().hex())
        except Exception as e:
            row.append(f'!{type(e).__name__}')
    return row


def check_baseline(scale: int) -> bool:
    rng = random.Random(4)
    real = [json.loads(p.read_text()) for p in (REF / '.secrets.baseline', REF / 'test_data/baseline.file')]
    texts = [json.dumps({**data, 'version': version}) for data in real for version in VERSIONS + ODD_VERSIONS]
    texts += [json.dumps(value) for value in ODD]
    texts += ['', '{', '{"version": "1.5.0"}', '{"version": "1.5.0", "results": {}}', '1' * 5000, '[' * 100000]
    for _ in range(60_000 * scale):
        data = random_baseline(rng)
        for _ in range(rng.choice([0, 0, 1, 1, 2, 4])):
            mutate_tree(rng, data)
        if rng.random() < 0.05:
            data['version'] = rng.choice(ODD_VERSIONS)
        texts.append(json.dumps(data))
    for _ in range(500 * scale):
        data = copy.deepcopy(rng.choice(real))
        for _ in range(rng.randrange(1, 4)):
            mutate_tree(rng, data)
        texts.append(json.dumps(data))
    names = [rng.choice(['', 'b.json', 'd\u00e9/.secrets.baseline']) for _ in texts]
    wordlist.open = gibberish.open = open_path
    os.chdir(REF)       # Word lists are named relative to it.
    want = [python_baseline(*case) for case in zip(texts, names)]
    got = [row.split('\t') for row in run('baseline', [
        f'{text.encode().hex()}\t{name.encode().hex()}\t{PROFILE}' for text, name in zip(texts, names)
    ])]
    refused, invalid, unordered = Counter(), 0, 0
    crashed = Counter(w[0] for w in want if w[0].startswith('!'))
    for w, g in zip(want, got):
        for i in range(3):
            if g[i].startswith('!Unsupported'):
                refused[g[i][1:]] += 1
                w[i] = g[i]
        g[0] = g[0].strip()
        if ' plugins:' in w[0]:
            invalid += 1
            keep = w[0].split(' ')[:3]
            w[0], g[0] = ' '.join(keep), ' '.join(g[0].split(' ')[:3])
        if w[0].startswith('unordered'):
            unordered += 1
            w[0] = g[0]
    print(f'  load refused by the reference: {dict(crashed)}')
    print(f'  loads whose order changes from run to run in the reference: {unordered}')
    print(f'  loads whose plugins the reference then refuses: {invalid}')
    print(f'  reported as unsupported by the port: {sum(refused.values())} of {3 * len(want)} results')
    for reason, count in refused.most_common():
        print(f'    {count:6} {reason}')
    return compare(f'baseline ({PROFILE})', texts, [' '.join(w) for w in want], [' '.join(g) for g in got])


def check_sets(scale: int) -> bool:
    def load(results):
        return SecretsCollection.load_from_baseline({'results': copy.deepcopy(results)})

    def state(c):
        return [hexed(c.json()), hexed(dict.fromkeys(c.files), True), str(len(c)), str(not c).lower()]

    def equal(a, b):
        return str(load(a).exactly_equals(load(b))).lower()

    rng = random.Random(5)
    rows, want = [], []
    exists = os.path.exists
    for _ in range(50_000 * scale):
        a, b = random_results(rng), random_results(rng)
        if rng.random() < 0.5:
            b = copy.deepcopy(a)
            for _ in range(rng.randrange(3)):
                items = rng.choice(list(b.values()) or [[]])
                if items:
                    item = rng.choice(items)
                    change = rng.randrange(5)
                    if change == 0:
                        items.remove(item)
                    elif change == 1:
                        item['line_number'] = rng.randrange(5)
                    elif change == 2:
                        item['is_secret'] = rng.choice([None, True, False])
                    elif change == 3:
                        item['is_verified'] = rng.random() < 0.5
                    else:
                        rng.shuffle(items)
        known = sorted({name.replace('\\', '/') for name in [*a, *b]})
        listed = rng.sample(known, rng.randrange(len(known) + 1))
        there = rng.sample(known, rng.randrange(len(known) + 1))
        rows.append('\t'.join(json.dumps(x).encode().hex() for x in (a, b, listed, there)))
        row = [*state(load(a)), *state(load(a) - load(b)), equal(a, b), equal(b, a)]
        merged = load(a)
        merged.merge(load(b))
        bare, trimmed = load(a), load(a)
        os.path.exists = there.__contains__
        bare.trim(filelist=listed)
        os.path.exists = exists
        trimmed.trim(load(b), listed)
        row += [*state(merged), *state(bare), *state(trimmed), str(trimmed.exactly_equals(load(a))).lower()]
        # What the hook saves after `exactly_equals` has deleted attributes from the secrets.
        assert row[-5] == hexed(trimmed.json())
        want.append(' '.join(row))
    return compare('collections', rows, want, run('sets', rows))


# Command line options

def random_options(rng):
    """A command line, and the steps `core/usage` takes for it."""
    def some(chance):
        return rng.random() < chance

    argv, steps = [], [['plugin', cls.__name__] for cls in get_mapping_from_secret_type_to_class().values()]
    names = [step[1] for step in steps]
    for name in rng.sample(names, rng.randrange(4)):
        argv += ['--disable-plugin', name]
        steps.append(['disable-plugin', name])
    for flag, name in (('--base64-limit', 'Base64HighEntropyString'), ('--hex-limit', 'HexHighEntropyString')):
        if some(0.3):
            value = rng.choice([0.0, 3.0, 4.5, 8.0, round(rng.uniform(0, 8), 3)])
            argv += [flag, str(value)]
            if value:       # The original ignores a limit of 0.
                steps.append(['limit', name, value])
    for flag, kind in (('--exclude-lines', 'line'), ('--exclude-files', 'file'), ('--exclude-secrets', 'secret')):
        if some(0.3):
            patterns = rng.sample(['x', '^test.*', '\u00e9"', ''], rng.randrange(1, 4))
            argv += [part for pattern in patterns for part in (flag, pattern)]
            steps.append(['patterns', f'detect_secrets.filters.regex.should_exclude_{kind}', patterns])
    if PROFILE == 'extras':
        if some(0.3):
            path = 'test_data/word_list.txt'
            argv += ['--word-list', path]
            steps.append(['word-list', path, sha1((REF / path).read_bytes()).hexdigest()])
        step = ['gibberish', '', 3.7, '']
        if some(0.3):
            argv += ['--gibberish-model', MODEL]
            step[1], step[3] = MODEL, sha1((REF / MODEL).read_bytes()).hexdigest()
        if some(0.3):
            limit = rng.choice([0.0, 2.0, 4.25])
            argv += ['--gibberish-limit', str(limit)]
            step[2] = limit or 3.7
        steps.append(step)
    mode = rng.randrange(3)
    argv += [['-n'], ['--only-verified'], []][mode]
    verification = 'detect_secrets.filters.common.is_ignored_due_to_verification_policies'
    steps.append(['disable-filter', verification] if mode == 0 else ['verify', '', mode == 1])
    for path in rng.sample([*settings.Settings().filters, 'no.such'], rng.randrange(3)):
        argv += ['--disable-filter', path]
        steps.append(['disable-filter', path])
    if some(0.2):
        path = 'detect_secrets.filters.heuristic.is_lock_file'
        argv += ['-f', path]
        steps.append(['filter', path])
    return argv, steps


def check_options(scale: int) -> bool:
    rng = random.Random(6)
    lines, rows, want = [], [], []
    os.chdir(REF)
    for _ in range(3_000 * scale):
        argv, steps = random_options(rng)
        reset_settings()
        try:
            ParserBuilder().add_console_use_arguments().parse_args(['scan', *argv])
            want.append(f'{hexed(settings.get_settings().json())} {python_settings()[1]} ')
        except KeyError:
            want.append('KeyError')
        lines.append(argv)
        rows.append(json.dumps(steps).encode().hex())
    return compare(f'options ({PROFILE})', lines, want, run('options', rows))


PARTS = {'options': check_options, 'json': check_json, 'float': check_float, 'baseline': check_baseline, 'sets': check_sets}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('-k', choices=PARTS, help='check one part')
    parser.add_argument('--scale', type=int, default=1, help='multiply the number of random cases')
    args = parser.parse_args()
    check_reference()
    log.disabled = True     # It reports every plugin it refuses.
    build('detect_secrets.state_probe.main', 'state-probe')
    results = [check(args.scale) for name, check in PARTS.items() if args.k in (None, name)]
    return 0 if all(results) else 1


if __name__ == '__main__':
    sys.exit(main())
