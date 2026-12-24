#!/usr/bin/env python3
"""Compare src/detect with the reference's plugins, secret by secret.

Run with the reference interpreter: .venv-extras/bin/python tools/detect_gate.py [--quick] [--seed N] [--jobs N]
Lines come from the reference repository, Django, upstream's tests and seeded mutations. Each line goes
through `plugin.analyze_line` for every plugin, and `KeywordDetector` for every kind of file. Both the
fast scan and the scan without the first pass must give the same secrets, whether lines touch in memory
or lie in the text of a whole file, and so must the reference's regexes on Blood's PCRE engine.
"""
import argparse
import ast
import base64
import math
import multiprocessing
import os
import random
import re
import struct
import subprocess
import sys
import tempfile
from collections import Counter
from collections import defaultdict
from pathlib import Path

from refenv import BUILD
from refenv import build
from refenv import CACHE
from refenv import check_reference
from refenv import REF

import requests

from detect_secrets.core.plugins.util import get_mapping_from_secret_type_to_class
from detect_secrets.plugins import keyword
from detect_secrets.plugins.high_entropy_strings import HighEntropyStringsPlugin
from detect_secrets.plugins.keyword import KeywordDetector
from detect_secrets.settings import transient_settings
from detect_secrets.util.filetype import determine_file_type
from detect_secrets.util.filetype import FileType
from regex_gate import EDGE_LINES
from regex_gate import to_pcre

PROBE = BUILD / 'detect-probe'
CLASSES = list(get_mapping_from_secret_type_to_class().values())
KEYWORD = CLASSES.index(KeywordDetector)
# One file name for each of `KeywordDetector`'s five sets of patterns.
KINDS = ['a.py', 'a.yaml', 'a.go', 'a.c', 'a.cpp']
EXTENSIONS = """cls example eyaml go java js m php py pyi swift tf yaml yml cs c cpp cnf conf cfg cf ini
properties toml txt PY Yaml h json""".split()


def blocked(*args, **kwargs):
    raise RuntimeError('a plugin tried to use the network')


requests.Session.request = blocked


# --- the reference -----------------------------------------------------------------------------

PLUGINS = {}
COVERED = Counter()


def plugins(options):
    if options not in PLUGINS:
        b64, hexadecimal, exclude = options
        made = []
        for cls in CLASSES:
            if cls is KeywordDetector:
                made.append(cls(keyword_exclude=exclude))
            elif issubclass(cls, HighEntropyStringsPlugin):
                made.append(cls(limit=hexadecimal if cls.__name__.startswith('Hex') else b64))
            else:
                made.append(cls())
        PLUGINS[options] = made
    return PLUGINS[options]


def expected(job):
    """Hits of a slice of lines: {(line, plugin): secrets}, then one such mapping per kind for keywords."""
    first, lines, options, eager = job
    out, by_kind = {}, [{} for _ in KINDS]
    for n, line in enumerate(lines, first):
        for p, plugin in enumerate(plugins(options)):
            for k, kind in enumerate(KINDS):
                # `_scan_line` passes this only to plugins that name it as a parameter.
                extra = {'enable_eager_search': True} if eager and isinstance(plugin, HighEntropyStringsPlugin) else {}
                found = plugin.analyze_line(filename=kind, line=line, line_number=1, **extra)
                if found:
                    where = by_kind[k] if p == KEYWORD else out
                    where[n, p] = {s.secret_value.encode() for s in found}
                if p != KEYWORD:
                    break
    return out, by_kind


def reference(pool, lines, options, eager=False):
    size = 2000
    jobs = [(i, lines[i:i + size], options, eager) for i in range(0, len(lines), size)]
    out, by_kind = {}, [{} for _ in KINDS]
    for one, kinds in pool.imap_unordered(expected, jobs):
        out.update(one)
        for whole, part in zip(by_kind, kinds):
            whole.update(part)
    return [{**out, **kind} for kind in by_kind]


# --- the port ----------------------------------------------------------------------------------

def write_lines(path, lines):
    with open(path, 'wb') as f:
        for line in lines:
            data = line.encode()
            f.write(struct.pack('<I', len(data)) + data)
    return path


def probe(*args):
    result = subprocess.run([PROBE, *map(str, args)], capture_output=True)
    if result.returncode:
        sys.exit(f'detect-probe {args[0]} failed ({result.returncode}): {result.stderr.decode()[-2000:]}')
    return result.stdout


def hits(output, title):
    out, last = defaultdict(set), (-1, -1)
    for row in output.decode().splitlines():
        if row.startswith(('trouble', 'budget')):
            sys.exit(f'{title}: {row}')
        line, plugin, secret = row.split(' ')
        key = int(line), int(plugin)
        if key < last:
            sys.exit(f'{title}: hits out of order at {key}')
        last = key
        secret = bytes.fromhex(secret)
        if secret in out[key]:
            sys.exit(f'{title}: duplicate hit at {key}')
        out[key].add(secret)
    return out


def compare(title, lines, want, got):
    if want == got:
        return True
    keys = sorted(k for k in want.keys() | got.keys() if want.get(k) != got.get(k))
    print(f'FAIL {title}: {len(keys)} difference(s)')
    for key in keys[:6]:
        line = lines[key[0]]
        print(f'  {CLASSES[key[1]].__name__} on {line[:300]!r}{"..." if len(line) > 300 else ""}')
        print(f'    reference {sorted(want.get(key, ()))[:4]}\n    port      {sorted(got.get(key, ()))[:4]}')
    return False


def check_lines(pool, folder, title, lines, options=(4.5, 3.0, ''), eager=False, modes=('scan', 'every')):
    path = write_lines(folder / 'lines', lines)
    want = reference(pool, lines, options, eager)
    ok = True
    for mode in ('eager',) if eager else modes:
        for kind, expect in zip(KINDS, want):
            name = f'{title}, {mode}, {kind}'
            ok &= compare(name, lines, expect, hits_dict(probe(mode, *options, kind, path), name))
    if not eager:
        ok &= check_file(folder, title, lines, options, want)
    total = sum(len(s) for kind in want for s in kind.values())
    print(f'{"ok  " if ok else "FAIL"} {title}: {len(lines)} lines x {len(KINDS)} kinds, {total} secrets in the reference')
    for (_, plugin), secrets in want[0].items():
        COVERED[plugin] += len(secrets)
    return ok


def check_file(folder, title, lines, options, want):
    """The same lines as one file, with trailing space for `Lines.adopt` to leave out."""
    # A file's lines are stripped before plugins see them, so a line that isn't can't come from one.
    kept = [n for n, line in enumerate(lines) if '\n' not in line and line == line.rstrip()]
    number = {n: i for i, n in enumerate(kept)}
    path, ok = folder / 'file.txt', True
    ends = ['\n', '\n', '\n', ' \n', '\t \n', '\r\n', '\u00a0\n', '\u3000\x1f\n', ' ' * 70 + '\n']
    path.write_bytes(''.join(lines[n] + ends[n * 7 % len(ends)] for n in kept).encode())
    for kind, expect in zip(KINDS, want):
        name = f'{title}, adopt, {kind}'
        expect = {(number[n], p): s for (n, p), s in expect.items() if n in number}
        ok &= compare(name, [lines[n] for n in kept], expect, hits_dict(probe('adopt', *options, kind, path), name))
    return ok


def split_lines(rng, lines, count):
    """Consecutive pieces of lines, so that what a rule needs lies across a boundary or right beside one."""
    out = []
    while len(out) < count:
        text = rng.choice(lines)[:300]
        while text:
            size = rng.choice([1, 2, 3, 5, 10, 20, 40, 300])
            out.append(text[:size].rstrip())
            text = text[size:]
    return out


def hits_dict(output, name):
    if 'eager' in name.split(', '):
        rows = sorted(output.splitlines(), key=lambda r: tuple(map(int, r.split(b' ')[:2])) if r[:1].isdigit() else (-1,))
        output = b'\n'.join(rows)
    return dict(hits(output, name))


def check_regexes(pool, folder, lines):
    """The reference's regexes on Blood's engine, for the plugins that are nothing but regexes."""
    path = write_lines(folder / 'lines', lines)
    ok = True
    want = reference(pool, lines, (4.5, 3.0, ''))
    simple = [p for p, c in enumerate(CLASSES) if hasattr(c, 'denylist') and c.__name__ != 'JwtTokenDetector']
    specs = ''
    for p in simple:
        for regex in CLASSES[p].denylist:
            groups = ','.join(map(str, range(1, regex.groups + 1))) or '0'
            specs += f"{p}\tfindall\t{groups}\t{'i' if regex.flags & re.IGNORECASE else '-'}\t{to_pcre(regex).encode().hex()}\n"
    ok &= regex_pass(folder, path, lines, specs, 'token regexes', want[0], set(simple))
    for kind, expect in zip(KINDS, want):
        table = keyword.REGEX_BY_FILETYPE.get(determine_file_type(kind), keyword.QUOTES_REQUIRED_DENYLIST_REGEX_TO_GROUP)
        specs = ''.join(
            f"{KEYWORD}\tsearch\t{group}\t{'i' if regex.flags & re.IGNORECASE else '-'}\t{to_pcre(regex).encode().hex()}\n"
            for regex, group in table.items()
        )
        ok &= regex_pass(folder, path, lines, specs, f'keyword regexes, {kind}', expect, {KEYWORD})
    print(f'{"ok  " if ok else "FAIL"} regexes on Blood\'s PCRE engine: {len(lines)} lines')
    return ok


def regex_pass(folder, path, lines, specs, title, want, keep):
    patterns = folder / 'patterns'
    patterns.write_text(specs)
    got, spent = defaultdict(set), set()
    for row in probe('regex', patterns, path).decode().splitlines():
        a, b, c = (row + ' ').split(' ')[:3]
        if a == 'budget':
            spent.add((int(b), int(c)))
        else:
            got[int(a), int(b)].add(bytes.fromhex(c))
    if spent:
        print(f'     {title}: {len(spent)} searches ran out of steps and are not compared')
    return compare(
        title, lines, {k: v for k, v in want.items() if k[1] in keep and k not in spent},
        {k: v for k, v in got.items() if k not in spent},
    )


# --- inputs ------------------------------------------------------------------------------------

def file_lines(root):
    seen = {}
    for path in sorted(root.rglob('*')):
        if path.is_file() and not path.is_symlink() and '.git' not in path.parts and path.suffix != '.pyc':
            try:
                text = path.read_text(encoding='utf-8')
            except UnicodeDecodeError:
                continue
            for line in text.split('\n'):
                seen.setdefault(line.rstrip())
    return list(seen)


def test_payloads():
    """Every string in upstream's tests, whole and line by line."""
    seen = {}
    for path in sorted((REF / 'tests').rglob('*.py')):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                seen.setdefault(node.value.rstrip())
                for line in node.value.split('\n'):
                    seen.setdefault(line.rstrip())
    return list(seen)


ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
FOLDS = {'s': '\u017f', 'k': '\u212a', 'i': '\u0131\u0130', 'S': '\u017f', 'K': '\u212a', 'I': '\u0131\u0130'}
SEPARATORS = [
    '=', ' = ', ':', ': ', ' := ', ' => ', '=>', '::', ' == ', ' != ', '===', ' !== ', '====', '  ', '(', '.assign(',
    '[] = ', '[25] = ', '\\', ' = @', "'] = ", '"]: ', "']=", ' \u00a0=\u3000', '\t=\n', ':\n', '\x1c=', '"', ' ', ', ',
]
QUOTES = ['"', "'", '`', '', '', '""', '\\"']
JUNK = [
    '\n', '\r', '\v', '\f', '\x1c', '\x85', '\u00a0', '\u2028', '\u3000', '\u00e9', '\u0661', '\u0301', '\U0001d7d8', '\U0001f511',
    '\u017f', '\u212a', '\u0131', '\u0130', '\u00f1', '\u00d1', '\u4e2d', '\u00b2', '-', '_', '.', ',', ';', '`', '"', "'", '=', '!',
    '@', '/', '\\', ' ', '[', ']', '(', ')', ':', '0', '9', 'a', 'f', 'Z',
]
NAMES = """api_key apikey auth_key service_key account_key db_key database_key priv_key private_key client_key db_pass
database_pass key_pass password passwd pwd secret contrase\u00f1a contrasena my_password_secure cl_api_key cloudant_key
clou-password cl-pw cl_token ibm_cloud_iam_api_key ibm-iam-key iam_password cloud_token token key cos_secret_access_key
ibm_cos_hmac_secret_key secret-access-key softlayer_api_key sl_token sl-password sl_api_pass aws_secret_access_key aws
[password] ["api_key"] pass word""".split()


def bits(rng, alphabet, least, most=None):
    return ''.join(rng.choices(alphabet, k=rng.randint(least, most or least)))


def token(rng):
    """Something shaped like one of the secrets, with lengths around each limit."""
    near = lambda n: max(1, n + rng.choice((0, 0, 0, 0, 1, -1, 2)))  # noqa: E731
    low, hexa, tok = ALNUM[:26] + ALNUM[52:], '0123456789abcdef', ALNUM + '_-'
    b = lambda alphabet, n: bits(rng, alphabet, near(n))  # noqa: E731
    pick = rng.choice
    return pick([
        lambda: 'AKC' + b(ALNUM, 10), lambda: 'AP' + pick('0123456789ABCDEFGI\u0663') + b(ALNUM, 8),
        lambda: pick(['A3T' + pick('AZ09a'), 'ABIA', 'ACCA', 'AKIA', 'ASIA', 'AXIA']) + b(ALNUM[26:], 16),
        lambda: b(ALNUM + '/+', 40), lambda: 'AccountKey=' + b(ALNUM + '+/=', 88),
        lambda: f'{pick(["http", "https", "ftp", ""])}://{b(tok, 5)}:{b(low + "!%", 8)}@{b(low, 6)}.com',
        lambda: f'http{pick(["", "s"])}://{b(low, 4)}:{pick([b(hexa, 64), b(ALNUM[:26], 24)])}@{b(tok, 4)}.cloudant.com',
        lambda: b(hexa, 64), lambda: b(ALNUM[:26], 24), lambda: b(tok, 44), lambda: b(hexa, 48), lambda: b(low, 64),
        lambda: pick('MNOP') + '.'.join((b(tok, 24), b(tok, 6), b(tok, 27))),
        lambda: pick(['ghp', 'gho', 'ghu', 'ghs', 'ghr', 'ghx']) + '_' + b(ALNUM + '_', 36),
        lambda: pick(['glpat', 'gldt', 'glft', 'glsoat', 'glrt', 'glimt', 'glptt', 'gloas', 'glagent']) + '-'
        + b(tok, pick([20, 25, 40, 50, 64, 1024])),
        lambda: 'GR1348941' + b(tok, 20), lambda: 'glcbt-' + pick(['', 'a1_', 'zz_']) + b(tok, 20),
        lambda: '.'.join(str(pick([0, 1, 8, 9, 10, 16, 20, 31, 32, 99, 100, 127, 168, 172, 192, 200, 249, 254, 255, 256, '01']))
                         for _ in range(pick([3, 4, 4, 4, 4, 5]))) + pick(['', '', ':80', ':123456', ':\u0661', '.', ':80.', 'x']),
        lambda: jwt(rng), lambda: b(low, 32) + '-us' + bits(rng, '0123456789', 1, 3),
        lambda: '//' + b(low, 5) + '/:_authToken=' + pick(['', ' ', '\n']) + pick(['npm_' + b(ALNUM, 9), b(hexa + '-', 36)]) + pick(['', ' x']),
        lambda: 'sk-' + pick(['', 'proj-']) + b(ALNUM, 20) + 'T3BlbkFJ' + b(ALNUM, 20),
        lambda: 'BEGIN ' + pick(['', 'RSA ', 'DSA ', 'EC ', 'PGP ', 'OPENSSH ', 'SSH2 ENCRYPTED ']) + 'PRIVATE KEY' + pick(['', ' BLOCK']),
        lambda: 'PuTTY-User-Key-File-2',
        lambda: pick(['pypi-AgEIcHlwaS5vcmc', 'pypi-AgENdGVzdC5weXBpLm9yZw']) + b(tok, 70),
        lambda: 'SG.' + b(tok, 22) + '.' + b(tok, 43),
        lambda: 'xox' + pick('abpostr\u017f') + '-' + ''.join(b('0123456789\u0661', 3) + '-' for _ in range(pick([0, 1, 2]))) + pick(['', b(low, 6)]),
        lambda: 'https://hooks.slack.com/services/T' + b(ALNUM, 8) + '/B' + b(ALNUM, 8) + '/' + b(ALNUM, 24),
        lambda: f'http{pick(["", "s"])}://api.softlayer.com/soap/{pick(["v3", "v3.1", "v3/1", "v2"])}/' + b(low, 64),
        lambda: 'sq0csp-' + b(tok + '\\', 43), lambda: pick('rsx') + 'k_live_' + b(ALNUM, 24),
        lambda: b('0123456789', 9) + ':' + b(tok, 35), lambda: pick(['AC', 'SK']) + b(low, 32),
        lambda: b(ALNUM, 30), lambda: b('0123456789', 12), lambda: b(hexa, 12), lambda: b(ALNUM + '+/=\\-_', 60),
    ])()


def jwt(rng):
    encode = lambda s: base64.urlsafe_b64encode(s).decode()  # noqa: E731
    head = rng.choice([b'{"alg":"HS256"}', b'{"a":NaN}', b'{"a":-Infinity, "b":[]}', b'{"a":1,}', b'{"a":"\\ud800"}', b'{"a":01}',
                       b'{"a":"\xff"}', b'{"a":{"b":[1,2.5e-3,null]}} ', b'{"a":"\x01"}', b'{"a":"\\x"}', b'{"":' + b'9' * 4301 + b'}'])
    body = rng.choice([b'{"sub":"1"}', b'1', b'"x"', b'[]', b'', b'nul', b'true ', b'{"a" : 1.}', b'-', b'-0', b'\xef\xbb\xbf{}', b'[1,2', b'1 2'])
    parts = [encode(head), encode(body), bits(rng, ALNUM + '-_', 1, 43)]
    parts = [p if rng.random() < .3 else p.rstrip('=') for p in parts[:rng.choice([1, 2, 3, 3, 3])]]
    text = '.'.join(parts)
    if rng.random() < .3:
        at = rng.randrange(len(text))
        text = text[:at] + rng.choice(['=', '-', 'A', '.', '']) + text[at + rng.choice([0, 1]):]
    return text


def fold(rng, text):
    return ''.join(rng.choice(FOLDS[c]) if c in FOLDS and rng.random() < .3 else c for c in text)


def assignment(rng):
    name = rng.choice(NAMES)
    if rng.random() < .3:
        name = rng.choice([name.upper(), name.title(), fold(rng, name), 'my_' + name, name + '_x', '\u00e9' + name, 'x-' + name])
    quote = rng.choice(QUOTES)
    value = rng.choice([token(rng), token(rng), 'hunter2', 'a,b`', '`', '\u00e9t\u00e9 pass', 'x`y', '', 'v,', '$x'])
    text = quote + value + rng.choice([quote, quote, quote, '', "'", quote + ';'])
    if rng.random() < .15:
        return text + rng.choice([' == ', '!=', ' === ', '=', ' !==\n', '====']) + name
    return name + rng.choice(['', '', '', '"', "']", '[3]', '...']) + rng.choice(SEPARATORS) + text


def service_assignment(rng):
    """A name and a value for the plugins that use `build_assignment_regex`, right or nearly so."""
    pick = rng.choice
    dash = lambda: pick(['', '_', '-', '_', '-', '--'])  # noqa: E731
    hexa = '0123456789abcdefABCDEF'
    name, alphabet, size = pick([
        lambda: (pick(['cl', 'clou', 'cloudant', 'cloud']) + dash() + pick(['', 'api']) + pick(['key', 'pwd', 'pw', 'password', 'pass', 'token']),
                 *pick([(hexa, 64), (ALNUM[:52], 24)])),
        lambda: (pick(['', 'ibm']) + dash() + pick(['', 'cloud']) + dash() + pick(['', 'iam']) + dash() + pick(['', 'api']) + dash()
                 + pick(['key', 'pwd', 'password', 'pass', 'token']), ALNUM + '_-', 44),
        lambda: (pick(['', 'ibm']) + dash() + pick(['', 'cos']) + dash() + pick(['', 'hmac']) + dash() + 'secret' + dash() + pick(['', 'access'])
                 + dash() + 'key', hexa, 48),
        lambda: (pick(['sl', 'softlayer']) + dash() + pick(['', 'api']) + dash() + pick(['key', 'pwd', 'password', 'pass', 'token']), ALNUM, 64),
    ])()
    name = pick([name, name, name.upper(), fold(rng, name), 'my_' + name, 'x ' + name, '\u00e9' + name])
    value = bits(rng, alphabet, size + pick([0, 0, 0, 0, 1, -1]))
    if rng.random() < .1:
        value = fold(rng, value)
    quote = pick(['"', "'", '', ''])
    return (pick(['', '', '[', '["', '"', "'"]) + name + pick(['', '', '"', "'", ']', '"]', "']", ']"'])
            + pick([' ', '=', ': ', ' = ', ':=', '::', '=>', ' => ', '==', '  ', '', '\t=']) + quote + value + pick([quote, quote, '', ';', 'g', ' ']))


def mutate(rng, text):
    for _ in range(rng.choice([0, 1, 1, 2, 4])):
        at = rng.randint(0, len(text))
        text = text[:at] + rng.choice(JUNK) + text[at + rng.choice([0, 0, 1, 3]):]
    if rng.random() < .05:
        text = fold(rng, text)
    return text


def mutations(rng, corpus, count):
    seen = {}
    while len(seen) < count:
        if rng.random() < .05:
            seen.setdefault(token(rng) + rng.choice(['', '', ' x', '\nx']))
            continue
        parts = []
        for _ in range(rng.choice([1, 1, 2, 3])):
            parts.append(rng.choice([
                lambda: assignment(rng), lambda: assignment(rng), lambda: token(rng), lambda: service_assignment(rng),
                lambda: rng.choice(corpus)[:400], lambda: (lambda q: q + token(rng) + q)(rng.choice('\'"')),
            ])())
        text = rng.choice(['', '', ' ', '"', '\n', ', ']).join(parts)
        seen.setdefault(mutate(rng, text).rstrip())
    return list(seen)


def long_lines(rng, corpus):
    lines = []
    for size in (300, 3000, 20000):
        for _ in range(12):
            text = ''
            while len(text) < size:
                text += rng.choice([rng.choice(corpus)[:200], assignment(rng), token(rng), '","', ' ' * 70, '=' * 40])
            lines.append(text.rstrip())
    lines += [
        ';'.join(f'"{bits(rng, ALNUM, 30)}"' for _ in range(400)), 'secret' * 3000, 'password="' * 400, "'a" * 2000,
        'key=' + '"' * 500, 'a`b' * 300 + ' == secret', '1.2.3.4 ' * 500, '"' + 'deadbeef01' * 900 + '"', '"' + '7' * 4300 + '"',
        '"' + '7' * 4301 + '"', '"' + '1234567890' * 431 + '"', 'eyJ' * 1500 + '.', 'sk-' * 1500, '://a:b@' * 700, 'aws' * 300 + 'key' * 300,
        'secret= `a ' * 60, 'secret= `a ' * 60 + '`', 'secret= `a ' * 30 + 'b`; ' + 'secret `a ' * 30, 'secret `a,` ' * 40 + '`;',
        '`a ' * 80 + '` == secret', '`a` ' * 40 + '== password `b', '"a` ' * 30 + '` == x == secret', 'secret ' * 200 + '= "x"',
        '"v" ==' + ' ' * 300 + 'secret', '"v" != ' + 'x' * 300 + 'secret', '"v" == ' + '\u00e9' * 150 + 'secret', ' ' * 300 + 'secret',
    ]
    return lines


# --- other checks ------------------------------------------------------------------------------

def check_names(folder):
    want = ''.join(f'{c.__name__}\t{c.secret_type}\t{c.__name__}\n' for c in CLASSES)
    names = [f'{stem}{ext}' for ext in ('', '.', *(f'.{e}' for e in EXTENSIONS))
             for stem in ('a', '', '.', '..a', 'x/a', 'x.py/a', 'x.py/', 'a.b', '\u00e9', 'x/.', 'x/..')]
    order = dict(zip(FileType, """Cls Example Go Java JavaScript Php ObjectiveC Python Swift Terraform Yaml CSharp C CPlusPlus
        Config Ini Properties Toml Other""".split()))
    types = [order[determine_file_type(name)] for name in names]
    got = [t.rpartition('.')[2] for t in probe('types', write_lines(folder / 'lines', names)).decode().split()]
    ok = probe('names').decode() == want and types == got
    for name, a, b in zip(names, types, got):
        if a != b:
            print(f'  {name!r}: reference {a}, port {b}')
    print(f'{"ok  " if ok else "FAIL"} plugin names, and the types of {len(names)} file names')
    return ok


def check_kinds(folder, lines):
    """Every extension must use the right set of keyword patterns."""
    path, ok = write_lines(folder / 'lines', lines), True
    plugin = KeywordDetector()
    for ext in EXTENSIONS:
        name = f'a.{ext}'
        want = {}
        for n, line in enumerate(lines):
            found = plugin.analyze_line(filename=name, line=line)
            if found:
                want[n, KEYWORD] = {s.secret_value.encode() for s in found}
        got = {k: v for k, v in hits_dict(probe('scan', 4.5, 3.0, '', name, path), name).items() if k[1] == KEYWORD}
        ok &= compare(f'keywords in {name}', lines, want, got)
    print(f'{"ok  " if ok else "FAIL"} keyword patterns for {len(EXTENSIONS)} extensions')
    return ok


def check_log(largest):
    out = []
    for n in range(1, largest + 1):
        total = 0
        for k in range(1, n + 1):
            total = (total * 31 + struct.unpack('<Q', struct.pack('<d', math.log(k / n)))[0]) & (2**64 - 1)
        out.append(total)
    ok = list(map(int, probe('log', largest).split())) == out
    ok &= math.log(2) == 0.6931471805599453  # `LN2` in the port.
    print(f'{"ok  " if ok else "FAIL"} log(k / n) bit for bit for every n up to {largest}, and log(2)')
    return ok


# Limits for base64 and hex, each with how often the characters of a string occur whose entropy is exactly that.
EXACT = (
    (4.5, [18, 12] + [3] * 16 + [2] * 3 + [1] * 12, 3.0, [9, 3, 3] + [1] * 9),
    (4.5, [12, 9, 9, 8] + [3] * 16 + [1] * 10, 3.0, [27, 9, 9] + [3] * 9),
    (4.0, [18, 18, 9, 8, 8, 6, 2, 2, 2] + [1] * 23, 3.0, [32, 27, 4, 4, 4] + [3] * 5 + [2] * 4 + [1] * 2),
    (3.5, [9, 9, 6, 3, 3] + [2] * 9, 3.5, [27] + [8] * 5 + [4] * 3 + [3] * 5 + [1] * 2),
    (4.25, [12, 12, 12, 9, 9] + [3] * 8 + [1] * 18, 3.25, [18] + [3] * 4 + [2] * 9),
    (5.0, [9] + [3] * 26 + [1] * 9, 2.5, [12, 9, 9, 8, 8, 1, 1]),
)


def check_exact(pool, folder, rng, count):
    """Strings whose true entropy is the limit. Rounding decides on which side they fall, and the last bit of a
    single logarithm can change that, so only the same `log` and the same order of adding get them all right."""
    ok = True
    for b64, b64_counts, hexadecimal, hex_counts in EXACT:
        lines, above, exact = [], [], []
        for name, limit, counts, alphabet in (
            ('Base64HighEntropyString', b64, b64_counts, ALNUM + '+/\\-_='),
            ('HexHighEntropyString', hexadecimal, hex_counts, '0123456789abcdefABCDEF'),
        ):
            plugin = next(p for p in plugins((b64, hexadecimal, '')) if type(p).__name__ == name)
            made = []
            while len(made) < count:
                chars = rng.sample(alphabet, len(counts))
                text = [c for c, n in zip(chars, counts) for _ in range(n)]
                rng.shuffle(text)
                if not all(c.isdigit() for c in chars):  # Numbers have their own formula.
                    made.append(''.join(text))
            scores = [plugin.calculate_shannon_entropy(text) for text in made]
            if max(abs(score - limit) for score in scores) > 1e-12:
                sys.exit(f'{counts} do not have an entropy of {limit}')
            above.append(sum(score > limit for score in scores))
            lines += [f'key = "{text}"' for text in made]
        title = f'entropy of exactly {b64} and {hexadecimal}, {above[0]} and {above[1]} of {count} rounded above'
        ok &= check_lines(pool, folder, title, lines, (b64, hexadecimal, ''))
    return ok


def check_describe(rng, folder, count):
    ok = True
    b64 = ALNUM + '+/\\-_='
    secrets = [bits(rng, b64[:rng.randint(1, len(b64))], 1, rng.choice([4, 40, 300])) for _ in range(count)]
    hexes = [bits(rng, rng.choice(['0123456789', '01', '0123456789abcdef', '0123456789abcdefABCDEF', '7']), 1, rng.choice([4, 20, 200]))
             for _ in range(count)] + ['0' * 4300, '0' * 4301, '10', '1', 'a', '']
    for limits in ((4.5, 3.0), (3.2, 2.585), (0.0, 0.0), (8.0, 8.0)):
        made = plugins((*limits, ''))
        for name, values in (('Base64HighEntropyString', secrets), ('HexHighEntropyString', hexes)):
            p = [c.__name__ for c in CLASSES].index(name)
            from detect_secrets.core.potential_secret import PotentialSecret
            want = [made[p].format_scan_result(PotentialSecret('t', 'f', v)) for v in values]
            got = probe('describe', *limits, '', p, write_lines(folder / 'lines', values)).decode().split('\n')[:-1]
            if want != got:
                ok = False
                print([(v, a, b) for v, a, b in zip(values, want, got) if a != b][:3])
    print(f'{"ok  " if ok else "FAIL"} descriptions of {len(secrets) + len(hexes)} secrets at 4 pairs of limits')
    return ok


def check_refusals(folder):
    import io
    import logging
    values = ['9', '8', '8.0', '8.000001', '-1', '0', '-0.5', '3', '1' + '0' * 400, "'x'", "''", "'('", 'True', 'False', 'None', '[]', '[None]',
              '{}', "{'a': None}", '0.0', '1.5', "'fine'"]
    cases = [(name, option, ast.literal_eval(v)) for v in values for option in ('limit', 'keyword_exclude', 'other')
             for name in ('Base64HighEntropyString', 'HexHighEntropyString', 'KeywordDetector', 'AWSKeyDetector', 'Nope')]
    want, rows = [], []
    log = logging.getLogger('detect-secrets')
    for name, option, value in cases:
        stream = io.StringIO()
        old = log.handlers[0].setStream(stream)
        try:
            with transient_settings({'plugins_used': [{'name': name, option: value}]}) as _:
                from detect_secrets.settings import get_plugins
                get_plugins()
            want.append('ok')
        except re.error:
            want.append('re.error')
        except Exception as e:
            want.append(logged(stream.getvalue()) + type(e).__name__ + (f': {e}' if str(e) else '') + '\n')
        finally:
            log.handlers[0].setStream(old)
        kind = {type(None): 'none'}.get(type(value), type(value).__name__)
        rows.append(f'{name}\t{option}\t{kind}\t{value}')
    got = [g if g == 'ok' else bytes.fromhex(g).decode()
           for g in probe('new', write_lines(folder / 'lines', rows)).decode().split()]
    got = ['re.error' if g.startswith('re.error') else g for g in got]
    ok = want == got
    for row, a, b in zip(rows, want, got):
        if a != b:
            print(f'  {row[:80]!r}\n    reference {a!r}\n    port      {b!r}')
    print(f'{"ok  " if ok else "FAIL"} {len(cases)} plugin options, accepted or refused')
    return ok


def check_depth(folder):
    """The deepest JSON in a token that the original's command survives, and the port's answer."""
    ok = True
    for depth, crashes in ((9987, False), (9988, True)):
        body = b'{"a":' + b'[' * (depth - 1) + b']' * (depth - 1) + b'}'
        line = '.'.join(base64.urlsafe_b64encode(b).decode().rstrip('=') for b in (body, b'{}', b'x'))
        (folder / 'deep.txt').write_text(line + '\n')
        command = [Path(sys.executable).parent / 'detect-secrets', 'scan', '-n', '--all-files', 'deep.txt']
        reference = 'RecursionError' in subprocess.run(command, cwd=folder, capture_output=True, text=True).stderr
        path = write_lines(folder / 'lines', [line])
        port = b'trouble RecursionError' in probe('scan', 4.5, 3.0, '', 'a.txt', path)
        ok &= reference == port == crashes
    print(f'{"ok  " if ok else "FAIL"} a token nested too deep is reported, as the original crashes')
    return ok


def logged(text):
    # `transient_settings` creates the plugins again on the way out, which repeats the log.
    lines = text.splitlines(keepends=True)
    half = len(lines) // 2
    return ''.join(lines[:half] if half and lines[:half] == lines[half:] else lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--quick', action='store_true', help='skip Django and use fewer mutations')
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--jobs', type=int, default=min(8, os.cpu_count()))
    parser.add_argument('--mutations', type=int, default=0)
    args = parser.parse_args()
    check_reference()
    build('detect_secrets.detect_probe.main', 'detect-probe')
    rng = random.Random(args.seed)
    ok = True
    with tempfile.TemporaryDirectory() as name, multiprocessing.Pool(args.jobs) as pool:
        folder = Path(name)
        ok &= check_names(folder)
        ok &= check_refusals(folder)
        ok &= check_depth(folder)
        ok &= check_log(300 if args.quick else 2000)
        ok &= check_exact(pool, folder, random.Random(args.seed), 300 if args.quick else 3000)
        ok &= check_describe(rng, folder, 2000 if args.quick else 20000)
        corpus = file_lines(REF)
        payloads = list(dict.fromkeys(test_payloads() + EDGE_LINES))
        ok &= check_lines(pool, folder, 'upstream test payloads', payloads)
        ok &= check_kinds(folder, payloads)
        ok &= check_lines(pool, folder, 'detect-secrets repository', corpus)
        long = long_lines(rng, corpus)
        ok &= check_lines(pool, folder, 'long lines', long)
        changed = mutations(rng, corpus + payloads, args.mutations or (20_000 if args.quick else 300_000))
        ok &= check_lines(pool, folder, f'mutations, seed {args.seed}', changed)
        few = payloads + changed[:20_000]
        ok &= check_lines(pool, folder, 'lines cut in pieces', split_lines(rng, few, 60_000 if args.quick else 400_000))
        ok &= check_regexes(pool, folder, few)
        ok &= check_lines(pool, folder, 'eager search', few, eager=True)
        for options in ((0.0, 0.0, ''), (3.0, 2.0, 'test|K\\d'), (1.5, 4.4, ''), (6.0, 4.5, ''), (8.0, 8.0, '')):
            ok &= check_lines(pool, folder, f'limits {options[0]} and {options[1]}, exclude {options[2]!r}', few, options)
        if not args.quick:
            ok &= check_lines(pool, folder, 'Django', file_lines(CACHE / 'corpus/django'))
    print('secrets compared, by plugin: ' + ', '.join(f'{c.__name__} {COVERED[p]}' for p, c in enumerate(CLASSES)))
    print('all equal' if ok else 'DIFFERENCES FOUND')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
