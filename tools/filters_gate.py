#!/usr/bin/env python3
"""Compare `detect_secrets.filters` with the original's filters.

Run with .venv-extras/bin/python tools/filters_gate.py [--lines N] [--made N] [--seed N].
Lines come from the reference's tree and `.cache/corpus/django`, secrets from running the original's
plugins over them, and more of both from a small grammar per filter. Each set of filters answers
through the original's `_is_filtered_out`, so its choice of passes and its `TypeError` rule count.
"""
import argparse
import json
import logging
import os
import random
import struct
import subprocess
import sys
import tempfile
import unicodedata
import warnings
from collections import Counter
from multiprocessing import Pool

from refenv import BUILD
from refenv import build
from refenv import CACHE
from refenv import check_reference
from refenv import MAC
from refenv import REF
from regex_gate import EDGE_LINES

import detect_secrets.filters.common  # noqa: F401  (the package doesn't import it itself)
import detect_secrets.settings as settings_module
from detect_secrets import filters
from detect_secrets.core import scan
from detect_secrets.core.plugins.util import get_mapping_from_secret_type_to_class
from detect_secrets.util.code_snippet import CodeSnippet

BASE = 'detect_secrets.filters.'
WORDS = BASE + 'wordlist.should_exclude_secret'
GIBBERISH = BASE + 'gibberish.should_exclude_secret'
SIMPLE = [
    'allowlist.is_line_allowlisted', 'heuristic.is_non_text_file', 'heuristic.is_lock_file',
    'heuristic.is_swagger_file', 'heuristic.is_indirect_reference', 'heuristic.is_sequential_string',
    'heuristic.is_potential_uuid', 'heuristic.is_likely_id_string', 'heuristic.is_templated_secret',
    'heuristic.is_prefixed_with_dollar_sign', 'heuristic.is_not_alphanumeric_string',
]
ODD = [
    '\u0130', '\u0131', '\u017f', '\u212a', '\xdf', '\ufb01', '\ufb03', '\ufb05', '\xe9', '\xc9', '\u0301', '\u03a3',
    '\u03c3', '\u03c2', '\u01c5', '\u1e9e', '\U0001f511', '\U00010400', '\x1c', '\x85', '\xa0', '\u2028', '\u0661', '\xb2', '\u203f',
    '\x0b', '\x0c', '\r', '\n', '\t', '\x00',
]


# --- The original -----------------------------------------------------------------------------

def reset():
    for cached in (
        settings_module.get_settings, settings_module.get_filters, settings_module.get_plugins,
        filters.wordlist.get_automaton, filters.gibberish.get_model, filters.common._get_baseline_filename,
        filters.regex._get_line_exclusion_regex, filters.regex._get_file_exclusion_regex,
        filters.regex._get_secret_exclusion_regex,
    ):
        cached.cache_clear()


def temporary(text):
    with tempfile.NamedTemporaryFile('w', delete=False, dir=CACHE, encoding='utf-8', newline='') as file:
        file.write(text)
    return file.name


def install(config):
    """Bring the original into the state `config` describes, and return its invalid filters."""
    reset()
    settings = settings_module.get_settings()
    # `None` makes an import fail as if the package weren't there. Loaded submodules would still work.
    for name in list(sys.modules):
        if name.split('.')[0] in ('ahocorasick', 'gibberish_detector'):
            del sys.modules[name]
    if config['profile'] == 'plain':
        sys.modules['ahocorasick'] = sys.modules['gibberish_detector'] = None
    paths = []
    try:
        for text, shortest in config.get('words', []):
            paths.append(temporary(text))
            filters.wordlist.initialize(paths[-1], shortest)
        for text in config.get('models', []):
            if text is not None:
                paths.append(temporary(text))
            filters.gibberish.initialize(paths[-1] if text is not None else None)
    finally:
        for path in paths:
            os.unlink(path)
    settings.filters = {f['path']: {k: v for k, v in f.items() if k != 'path'} for f in config['filters']}
    usable = {f.path for f in settings_module.get_filters()}
    return [path for path in settings.filters if path not in usable]


def ask(query, plugins):
    kind, filename, *rest = query
    if kind == 'F':
        return scan._is_filtered_out(['filename'], filename=filename)
    if kind == 'S':
        name, lo, hi, line, previous = rest
        found = {'filename': filename, 'secret': line[lo:hi], 'plugin': plugins[name], 'line': line}
        context = CodeSnippet([previous, line], 0, 1)
        return scan._is_filtered_out(['secret'], **found) or scan._is_filtered_out(
            ['context'], context=context, **found,
        )
    line, previous = rest
    context = CodeSnippet([previous, line], 0, 1)
    if kind == 'L':
        return scan._is_filtered_out(['line'], filename=filename, line=line, context=context)
    return filters.allowlist.is_line_allowlisted(filename, line, context)


def original(job):
    config, queries = job
    warnings.simplefilter('ignore')
    logging.disable(logging.CRITICAL)
    plugins = {c.__name__: c() for c in get_mapping_from_secret_type_to_class().values()}
    try:
        invalid = install(config)
    except Exception as error:
        return [f'error {type(error).__name__}: {error}'] + ['skipped'] * len(queries)
    rows = [' '.join(['ok', *invalid])]
    for query in queries:
        try:
            rows.append('1' if ask(query, plugins) else '0')
        except Exception as error:
            rows.append(f'stopped {type(error).__name__}: {error}')
    return rows


# --- The comparison ---------------------------------------------------------------------------

def encode(query):
    kind, filename, *rest = query
    out = [kind, filename.encode().hex()]
    if kind == 'S':
        name, lo, hi, line, previous = rest
        at = len(line[:lo].encode())
        out += [name, str(at), str(at + len(line[lo:hi].encode()))]
        rest = line, previous
    return '\t'.join(out + [text.encode().hex() for text in rest])


def probe(mode, lines):
    path = CACHE / 'filters.tsv'
    path.write_text('\n'.join(lines) + '\n')
    result = subprocess.run([BUILD / 'filters-probe', mode, path], capture_output=True, text=True)
    if result.returncode:
        sys.exit(f'filters-probe failed ({result.returncode}): {result.stderr[:2000]}')
    return result.stdout.split('\n')[:-1]


def same(want, got):
    if want == got:
        return True
    # Both stop. The first word names Python's exception; the rest of the text is for people.
    a, b = want.split(' ')[:2], got.replace('re.error', 'error').split(' ')[:2]
    return a[0] in ('stopped', 'error') and a == b


def compare(title, jobs, show):
    pieces = []
    for config, queries in jobs:
        for i in range(0, max(1, len(queries)), 4000):
            pieces.append((config, queries[i:i + 4000]))
    lines = []
    for config, queries in pieces:
        lines.append('C\t' + json.dumps(config).encode().hex())
        lines += map(encode, queries)
    with Pool() as pool:
        expected = pool.map(original, pieces, chunksize=1)
    actual = iter(probe('filters', lines))
    count, wrong = Counter(), 0
    for (config, queries), rows in zip(pieces, expected):
        got = [next(actual) for _ in rows]
        # The engine needs `every-line`; the original has no word for it.
        got[0] = got[0].removesuffix(' every-line')
        for i, (want, have) in enumerate(zip(rows, got)):
            count[want.split(' ')[0]] += 1
            if not same(want, have):
                wrong += 1
                if wrong <= show:
                    names = [f['path'].removeprefix(BASE) for f in config['filters']]
                    print(f'FAIL {names} {repr(queries[i - 1] if i else config)[:700]}\n  original {want}\n  blood    {have}')
    total = sum(count[k] for k in ('0', '1', 'stopped'))
    print(f"{title}: {total} answers, {wrong} wrong; {count['1']} skipped by a filter, "
          f"{count['stopped']} stopped; {count['ok']} configurations, {count['error']} refused")
    return wrong


# --- Inputs -----------------------------------------------------------------------------------

def read_lines():
    """Every distinct (filename, line, previous line)."""
    found = {}
    roots = [REF / n for n in ('test_data', 'tests', 'testing', 'detect_secrets', 'docs')]
    names = [p for root in roots for p in sorted(root.rglob('*'))]
    names += [p for p in sorted((CACHE / 'corpus/django').rglob('*')) if '.git' not in p.parts]
    files = []
    for path in names:
        if not path.is_file() or path.suffix == '.pyc':
            continue
        files.append(str(path))
        try:
            text = path.read_text(encoding='utf-8')
        except UnicodeDecodeError:
            continue
        name = 'x' + path.suffix
        previous = ''
        for line in text.splitlines(keepends=True):
            found.setdefault((line.rstrip(), previous), name)
            previous = line
    return files, [(name, line, previous) for (line, previous), name in found.items()]


def secrets_in(rows):
    """What the original's plugins find, without any filter."""
    plugins = {c.__name__: c() for c in get_mapping_from_secret_type_to_class().values()}
    out = []
    for number, (name, line, previous) in enumerate(rows):
        if len(line) > 3000:
            continue
        for plugin_name, plugin in plugins.items():
            context = CodeSnippet([previous, line], 0, 1)
            # Only `--string` asks for this, and only these plugins take it. It finds every word, so
            # some lines are plenty.
            eager_too = 'Entropy' in plugin_name and number % 8 == 0
            for eager in ({}, {'enable_eager_search': True}) if eager_too else ({},):
                for secret in plugin.analyze_line(
                    filename=name, line=line, line_number=1, context=context, **eager,
                ) or ():
                    lo = line.find(secret.secret_value)
                    if lo < 0:
                        out.append(('MISSING', plugin_name, secret.secret_value, line))
                    else:
                        out.append(('S', name, plugin_name, lo, lo + len(secret.secret_value), line, previous))
    return list(dict.fromkeys(out))


class Maker:
    COMMENTS = ['#', '//', '/*', "'", '--', '<!--', '*/', '-->', '# \t#', '<!-- #', ';', '<!', '/ *']
    PRAGMA = ['pragma:', ' pragma:', 'Pragma:', 'pragma: ', 'allowlist', 'whitelist', ' secret', '-secret', '_secret',
              ' nextline', '-nextline', 'pragma: allowlist secret', 'pragma: whitelist secret',
              'pragma: allowlist nextline secret', 'pragma:allowlist-nextline-secret', ' ', '  ', '\t', '\n', 'x', ' why ']
    INDIRECT = ['=', ':', ':=', '==', '!=', '!', ' ', '  ', 'a', 'get.key', '_', '-', '.', '(', ')', '[', ']', 'x = f(', '\x0b', ')]', '$', '"', '\n']
    IDS = ['id', 'ID', 'ids', '_id', '_ids', 'my', 'user', 'myid', 'userid', 'Id', 's', 'S', ' ', '=', ': ', '-', '_', 'x', 'k', '9', 'hidden']
    HEX = list('0123456789abcdefABCDEF')
    TEMPLATE = ['{', '}', '<', '>', '$', '${', 'a', '*', '1', '-', 'secret', ' ']
    FILES = ['swagger', 'Swagger', '/', '.', '..', '.lock', 'yarn.lock', 'Gemfile.lock', 'package-lock.json', '.json', '.yaml', '.yml',
             '.YAML', '.png', '.PNG', '.tar', '.gz', '.map', '.7z', '.css', 'a', 'b.', ' ', '\n', '\xe9', 'poetry.lock', 'x', '.p', 'ng', '.secrets.baseline']

    def __init__(self, rng):
        self.rng = rng
        self.plugins = sorted(c.__name__ for c in get_mapping_from_secret_type_to_class().values())

    def join(self, pieces, most):
        r = self.rng
        odd = ODD if r.random() < .3 else None
        return ''.join(r.choice(odd) if odd and r.random() < .15 else r.choice(pieces) for _ in range(r.randint(0, most)))

    def comment(self):
        r = self.rng
        lead = r.choice(['', '', ' ', '\t ', 'x = 1 ', '\x0b'])
        end = r.choice(['', ' ', '\t', '\n', '\n\n', ' \t\n', 'x', '*/', ' */ ', ' -->', '-->\t\n', ' why */', '\n*/', '\xa0', '\r'])
        word = r.choice(['allowlist', 'allowlist', 'whitelist', 'Allowlist'])
        nextline = r.choice(['', '', ' nextline', '-nextline', '  nextline'])
        middle = f"{r.choice([' ', '', '  '])}pragma:{r.choice(['', ' ', '  '])}{word}{nextline}{r.choice([' ', '-', '_'])}secret"
        return lead + r.choice(self.COMMENTS) + middle + end

    def filename(self):
        return self.join(self.FILES, 4) or 'x'

    def line(self):
        kind = self.rng.random()
        if kind < .3:
            return self.comment()
        if kind < .45:
            return self.join(self.COMMENTS + self.PRAGMA, 8)
        if kind < .9:
            return self.join(self.INDIRECT, 9)
        if kind < .95:
            # Around the limit of 1000 characters.
            return self.rng.choice(['x', '\xe9', ' ', '=']) * self.rng.randint(985, 1000) + self.join(self.INDIRECT, 9) + '=a()'
        return self.join(ODD, 6)

    def uuid(self):
        r = self.rng
        sizes = [8, 4, 4, 4, 12]
        if r.random() < .4:
            sizes[r.randrange(5)] += r.choice([-1, 1])
        text = '-'.join(''.join(r.choice(self.HEX) for _ in range(n)) for n in sizes)
        if r.random() < .3:
            at = r.randrange(len(text))
            text = text[:at] + r.choice(['g', '-', '\xe9', '_', '0']) + text[at + 1:]
        return r.choice(['', 'a', 'x-', '-', '\xe9']) + text + r.choice(['', '0', '-x'])

    def sequence(self):
        r = self.rng
        whole = r.choice([
            'ABCDEFGHIJKLMNOPQRSTUVWXYZ' * 2 + '0123456789+/', '0123456789' + 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' * 2 + '+/',
            '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ' * 2, '01234567890123456789', '0123456789ABCDEFABCDEF' * 2,
            'ABCDEFGHIJKLMNOPQRSTUVWXYZ=/',
        ])
        lo = r.randrange(len(whole))
        text = whole[lo:r.randint(lo, len(whole))]
        if r.random() < .5:
            text = text.lower()
        for a, b in (('ST', '\ufb05'), ('st', '\ufb06'), ('i', '\u0131'), ('s', '\u017f'), ('I', '\u0130'), ('F', '\ufb00')):
            if r.random() < .15:
                text = text.replace(a, b, 1)
        if r.random() < .2:
            text += r.choice(whole + '\n\xdf')
        return text

    def secret(self):
        r = self.rng
        kind = r.random()
        if kind < .2:
            return self.sequence()
        if kind < .4:
            return self.uuid()
        if kind < .6:
            return self.join(self.TEMPLATE, 5)
        if kind < .7:
            return self.join(self.HEX + ['-', '-'], 12)
        if kind < .85:
            words = ['pass', 'word', 'Token', 'the', '-', 'qz', 'xjq', 'KEY', '1', 'admin', '\u0130', 'test', 'thing', '/', '.']
            return self.join(words, 7)
        return self.join([chr(c) for c in range(33, 127)], 20)

    def query(self):
        r = self.rng
        secret = self.secret()
        before = self.join(self.IDS, 5) if r.random() < .7 else self.line()
        if r.random() < .1:
            before += secret
        after = r.choice(['', '"', ' # x', secret, '  # pragma: allowlist secret'])
        name = r.choice(self.plugins + ['KeywordDetector', 'Base64HighEntropyString', 'HexHighEntropyString'] * 6)
        line = before + secret + after
        return ('S', self.filename(), name, len(before), len(before) + len(secret), line, r.choice(['', '', self.comment()]))


def model_text(rng, letters, holes=0.0, low=1, high=100_000):
    counts = {
        a: {b: rng.randint(low, high) for b in letters if rng.random() >= holes} for a in letters
    }
    return json.dumps({'charset': letters, 'ngram_size': 2, 'counts': counts})


def with_options(name, **options):
    return {'path': BASE + name, **options}


def setup(entries, **more):
    return {'profile': 'extras', 'filters': entries, **more}


def user_configurations(rng):
    """Configurations with options, including broken ones."""
    lists = [
        [], ['a'], ['x', 'secret$'], ['^/'], [r'(?i)TOKEN'], [r'\w\s*=', r'\d{4}'], ['('], ['a', '(', 'b'], ['b*', '('],
        ['a', 5], [5], [None], 'ab', '(a', '', None, 5, {'a': 1}, [r'.*\.png$', 'swagger'], ['\xe9|\u0131'], [r'(?i)\bid\b'],
        ['(?P<a>x)(?P=b)'], [r'[^\W\d_]{3,}'], ['^$'], True, 1.5, [['a']],
    ]
    out = []
    for name in ('file', 'line', 'secret'):
        path = f'regex.should_exclude_{name}'
        for value in lists:
            out.append(setup([with_options(path, pattern=value)]))
            # Order decides whether the broken one is reached.
            out.append(setup([with_options(n) for n in SIMPLE] + [with_options(path, pattern=value)]))
            out.append(setup([with_options(path, pattern=value)] + [with_options(n) for n in SIMPLE]))
        out.append(setup([with_options(path)]))
    base = 'common.is_baseline_file'
    for options in ({}, {'filename': 'x'}, {'filename': '.secrets.baseline'}, {'filename': None}, {'filename': 'a/x'}, {'filename': ''}):
        out.append(setup([with_options(base, **options)]))
    out.append(setup([with_options(n) for n in (
        'heuristic.nope', 'nope.nope', 'heuristic.is_sequential_string.x', 'heuristic.is_templated_secret', 'regex.should_exclude_files',
    )]))
    out.append(setup([
        {'path': 'http://x/y'}, with_options('heuristic.is_templated_secret'),
    ]))

    lists = [
        ('password\nToken\n  thing  \n', 3), ('a\nqz\n\n', 1), ('', 3), ('ab\n', 3), ('\u0130\u03a3\n\xdf\xdf\xdf\r\nTEST\rkey', 2),
        ('test\ntesting\nest\n', 3), ('one\n', 3), ('\x1cpass\x85\n', 3), ('admin\n', 0), ('admin\n\n', -1), ('one\u2028two\nwo\x0bpa\n', 2),
    ]
    for words in lists:
        out.append(setup([{'path': WORDS, 'min_length': words[1], 'file_name': 'w', 'file_hash': ''}], words=[words]))
    for a, b in ((0, 1), (1, 2), (2, 0), (3, 3)):
        out.append(setup([{'path': WORDS, 'min_length': lists[b][1], 'file_name': 'w', 'file_hash': ''}], words=[lists[a], lists[b]]))
    out += [setup([{'path': WORDS}]), {'profile': 'plain', 'filters': [{'path': WORDS}]}]

    letters = 'abcdefghijklmnopqrstuvwxyz'
    for limit in (3.7, 0, 4, 2.5, 3.69, -1, 100, 'x', None, True, [1]):
        out.append(setup([{'path': GIBBERISH, 'limit': limit}], models=[None]))
    custom = {'path': GIBBERISH, 'limit': 3.0, 'model': 'm', 'file_hash': ''}
    for models in (
        [None, None], [None] * 3, [None] * 4, [None] * 7, [model_text(rng, letters)], [model_text(rng, letters + '019-/ \xe9\u0131')],
        [None, model_text(rng, 'abcxyz01')], [model_text(rng, 'abcdef-'), None], [model_text(rng, letters, holes=.2)],
        [model_text(rng, 'tokenpaswrd', low=1, high=15)] * 2, [model_text(rng, letters, low=0, high=3)],
        ['{'], ['[]'], ['{}'], ['{"charset": "ab"}'], ['{"charset": "", "counts": {}}'], ['{"charset": "ab", "counts": {}}'],
        ['{"charset": "ab", "counts": {"a": {"b": 0}}}'], ['{"charset": "ab", "counts": {"a": {"b": 3}}}'],
    ):
        out.append(setup([custom if models[-1] else {'path': GIBBERISH, 'limit': 3.7}], models=models))
    out += [setup([{'path': GIBBERISH}], models=[None]), setup([{'path': GIBBERISH, 'limit': 3.7}]), {'profile': 'plain', 'filters': [{'path': GIBBERISH}]}]
    return out


# --- Gibberish scores, bit for bit --------------------------------------------------------------

def compare_scores(rng, secrets, made):
    from gibberish_detector.detector import Detector
    letters = 'abcdefghijklmnopqrstuvwxyz'
    models = [[None] * n for n in (1, 2, 3, 4, 5, 12)]
    for _ in range(40):
        size = rng.choice([10, 1000, 10**6, 10**9])
        models.append([model_text(rng, letters + '0189+/-\xe9', high=size)])
    # Rows with one dominant pair, so that probabilities near 1 are covered as well.
    for _ in range(40):
        counts = {a: {b: rng.randint(1, 200) for b in 'abcd'} for a in 'abcd'}
        for a in 'abcd':
            counts[a][rng.choice('abcd')] = rng.randint(10_000, 10**8)
        models.append([json.dumps({'charset': 'abcd', 'counts': counts})])
    secrets = [s.lower() for s in secrets]
    lines, expected = [], []
    for model in models:
        config = setup([{'path': GIBBERISH, 'limit': 3.7, **({'model': 'm'} if model[-1] else {})}], models=model)
        install(config)
        detector = Detector(filters.gibberish.get_model(), 3.7)
        charset = ''.join(sorted(detector.iterator.charset)) if hasattr(detector.iterator, 'charset') else letters
        texts = rng.sample(secrets, min(len(secrets), made)) + [
            ''.join(rng.choice(charset) for _ in range(rng.randint(0, 40))) for _ in range(made)
        ]
        # Every pair alone shows its logarithm.
        texts += [a + b for a in charset for b in charset]
        lines.append('M\t' + json.dumps(config).encode().hex())
        expected.append('ok')
        for text in texts:
            lines.append(text.encode().hex())
            score = detector.calculate_probability_of_being_gibberish(text)
            expected.append(str(struct.unpack('<Q', struct.pack('<d', score))[0]))
    actual = probe('scores', lines)
    if len(actual) != len(expected):
        sys.exit(f'the probe gave {len(actual)} scores, not {len(expected)}')
    bad = [i for i in range(len(lines)) if actual[i] != expected[i]]
    if MAC:
        # Its `log` may give the next number where glibc's, which the port has, doesn't. See `docs/PARITY.md`.
        def number(bits):
            return struct.unpack('<d', struct.pack('<Q', int(bits)))[0]

        near = [i for i in bad if 'ok' not in (actual[i], expected[i]) and abs(int(actual[i]) - int(expected[i])) <= 4
                and (number(actual[i]) > 3.7) == (number(expected[i]) > 3.7)]
        bad = sorted({*bad} - {*near})
        print(f'gibberish scores off by the last bits, with the same answer at 3.7: {len(near)}')
    for i in bad[:5]:
        print(f'FAIL score {lines[i][:80]}: original {expected[i]}, blood {actual[i]}')
    print(f'gibberish scores: {len(lines) - len(models)} with {len(models)} models, {len(bad)} wrong')
    return len(bad)


def compare_lower(rng):
    """`str.lower` for every character, alone and where a capital sigma looks at its neighbours."""
    points = [chr(c) for c in range(0x110000) if unicodedata.category(chr(c)) not in ('Cn', 'Cs')]
    texts = points + [f'\u03a3{c}a' for c in points] + [f'a{c}\u03a3' for c in points] + [f'a\u03a3{c}' for c in points]
    pool = ['\u03a3', '\u03a3', 'a', 'B', ' ', '.', "'", '\u0301', '\xad', '1', '\u0130', '\u02b0', *ODD]
    texts += [''.join(rng.choice(pool) for _ in range(rng.randint(0, 9))) for _ in range(200_000)]
    actual = probe('lower', [t.encode().hex() for t in texts])
    bad = [t for t, have in zip(texts, actual, strict=True) if t.lower().encode().hex() != have]
    for text in bad[:5]:
        print(f'FAIL lower {text!r}')
    print(f'str.lower: {len(texts)} texts, {len(bad)} wrong')
    return len(bad)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lines', type=int, default=0, help='sample this many real lines')
    parser.add_argument('--made', type=int, default=60_000, help='made-up lines and secrets')
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--show', type=int, default=8)
    args = parser.parse_args()
    check_reference()
    build('detect_secrets.filters_probe.main', 'filters-probe')
    rng = random.Random(args.seed)
    files, rows = read_lines()
    if args.lines:
        rows = rng.sample(rows, min(args.lines, len(rows)))
    rows += [('x.py', line.rstrip(), '') for line in EDGE_LINES]
    with Pool() as pool:
        parts = pool.map(secrets_in, [rows[i:i + 2000] for i in range(0, len(rows), 2000)])
    secrets = list(dict.fromkeys(s for part in parts for s in part))
    missing = [s for s in secrets if s[0] == 'MISSING']
    secrets = [s for s in secrets if s[0] == 'S']
    print(f'{len(rows)} real lines, {len(secrets)} secrets in them; {len(missing)} secrets are not text of their line')
    for item in missing[:3]:
        print(f'    {item!r:.300}')

    maker = Maker(rng)
    made_lines = [(maker.filename(), maker.line().rstrip(), rng.choice(['', maker.comment(), maker.line()])) for _ in range(args.made)]
    made_secrets = [maker.query() for _ in range(args.made)]
    for kind, name, plugin, lo, hi, line, previous in rng.sample(secrets, min(len(secrets), args.made // 2)):
        # A real secret with one character replaced.
        at = rng.randint(0, len(line))
        line = line[:at] + rng.choice(ODD + list('_=:{}$<>#(')) + line[at:]
        made_secrets.append((kind, name, plugin, lo, max(lo, min(hi, len(line))), line, previous))
    names = [('F', n) for n in dict.fromkeys([*files, *(maker.filename() for _ in range(args.made))])]

    default = [with_options(n) for n in SIMPLE]
    all_of_them = setup([*default, {'path': GIBBERISH, 'limit': 3.7}, with_options('common.is_baseline_file', filename='x.json')], models=[None, None])
    line_queries = [('L', *r) for r in rows + made_lines]
    secret_queries = secrets + made_secrets
    wrong = 0
    for name in SIMPLE:
        module, function = name.split('.')
        queries = {
            'is_non_text_file': names, 'is_lock_file': names, 'is_swagger_file': names,
            'is_indirect_reference': line_queries,
            'is_line_allowlisted': line_queries + [('A', *q[1:]) for q in line_queries],
        }.get(function, secret_queries)
        wrong += compare(name, [(setup([with_options(name)]), queries)], args.show)
    wrong += compare('gibberish', [(setup([{'path': GIBBERISH, 'limit': 3.7}], models=[None]), secret_queries)], args.show)
    wrong += compare('all together', [(setup(default), names + line_queries + secret_queries), (all_of_them, names + line_queries + secret_queries)], args.show)
    some = [
        *rng.sample(names, 100), *rng.sample(line_queries, 200), *rng.sample([('L', *r) for r in made_lines], 100),
        *rng.sample(secrets, min(200, len(secrets))), *rng.sample(made_secrets, 300),
    ]
    wrong += compare('with options', [(c, some) for c in user_configurations(rng)], args.show)
    wrong += compare_lower(rng)
    wrong += compare_scores(rng, [q[5][q[3]:q[4]] for q in secret_queries], 400)
    return 1 if wrong else 0


if __name__ == '__main__':
    sys.exit(main())
