#!/usr/bin/env python3
"""Check that Blood's PCRE engine finds exactly what Python's `re` finds.

Run with the reference interpreter: .venv-extras/bin/python tools/regex_gate.py [--lines N]
Every compiled pattern in the reference is translated by `to_pcre`, then both engines search
the same lines and every span of every group is compared.
"""
import argparse
import importlib
import pkgutil
import re
import subprocess
import sys
import unicodedata
from collections import Counter
from collections import defaultdict

from refenv import BUILD
from refenv import build
from refenv import CACHE
from refenv import check_reference
from refenv import REF

# Lines chosen to separate Python's `re` from PCRE defaults.
EDGE_LINES = [
    'password = "caf\u00e9-\u00fcber-secret"',
    'contrase\u00f1a = "hunter2hunter2"', 'CONTRASE\u00d1A: "hunter2hunter2"',
    'pa\u017f\u017fword = "long-s folds to s"', 'api_\u212aey = "kelvin sign folds to k"',
    'secret\u00a0=\u00a0"nbsp is unicode whitespace"', 'secret\x1c=\x1d"python calls these space"',
    'secret\x85: "nel\x85inside"', 'secret = "vertical\x0btab"', 'secret = "form\x0cfeed"',
    'secret = "carriage\rreturn"', 'secret = "line\u2028separator"', 'secret: \u2029"paragraph"',
    'password\u0661 = "arabic digit is a word char"', '\u0661\u0662\u0663.1.1.1 1.2.3.4',
    '\u00e98.8.8.8', '8.8.8.8\u00e9', 'x\u00e9AKC1234567890abc ', '\u00a0AKC1234567890abc\u00a0',
    "'\u00e9' == password", '"a" != my_\u00e9_password_x', 'glpat-' + 'a' * 20 + '\u00e9',
    '\u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668:' + 'A' * 35, '', ' ', '"', '""', "''",
    'key="' + 'a' * 5000 + '"', 'secret' * 400, 'password = ' + '"' * 60, 'a@b://:' * 50,
    'password\u0301 = "combining mark"', 'password\u00b2 = "superscript two"',
    'password\u203f = "connector punctuation"', 'password\u2160 = "roman numeral"',
    'password\u200d = "zero width joiner"', 'password\u0903x = "spacing mark"',
    'glpat-' + 'a' * 20 + '\u0301', '8.8.8.8\u00b2', '\u203f8.8.8.8', '\u03018.8.8.8',
    'secret\x1f: \x1e"unit separator"', 'key: v \x1c# comment\x1fmore', 'key: v # a b\tc',
    'serv\u0131ce_key = "dotless i"', 'pr\u0130vate_key = "dotted capital i"',
    '\U0001f511 secret => "\U0001f511\U0001f511"', 'xoxb-\u0661-abc', 'XOXB-1-ABC',
]


def reference_patterns():
    """Every distinct compiled pattern reachable in the reference package."""
    import detect_secrets
    found = {}

    def add(name, value, depth=0):
        if isinstance(value, re.Pattern):
            found.setdefault((value.pattern, value.flags), name)
        elif depth < 3 and isinstance(value, (list, tuple, set)):
            for item in value:
                add(name, item, depth + 1)
        elif depth < 3 and isinstance(value, dict):
            for item in [*value, *value.values()]:
                add(name, item, depth + 1)

    for info in pkgutil.walk_packages(detect_secrets.__path__, 'detect_secrets.'):
        if info.name.endswith('__main__'):
            continue
        module = importlib.import_module(info.name)
        for name, value in vars(module).items():
            add(name, value)
            if isinstance(value, type) and value.__module__ == module.__name__:
                for attr, inner in vars(value).items():
                    add(f'{name}.{attr}', inner)

    from detect_secrets.filters import allowlist, heuristic
    from detect_secrets.plugins import high_entropy_strings as entropy
    from detect_secrets.plugins.base import RegexBasedDetector
    from detect_secrets.plugins.ibm_cos_hmac import IbmCosHmacDetector
    from detect_secrets.plugins.softlayer import SoftlayerDetector
    from detect_secrets.transformers import yaml as yaml_transformer
    for cls in (entropy.Base64HighEntropyString, entropy.HexHighEntropyString):
        plugin = cls()
        add(cls.__name__, plugin.regex)
        for exact in (True, False):
            with plugin.non_quoted_string_regex(exact):
                add(f'{cls.__name__}.unquoted.{exact}', plugin.regex)
    for name, function in vars(heuristic).items():
        if name.startswith('_get_') and name.endswith('_regex'):
            add(name, function())
    for comment in [('#', ''), ('//', ''), (r'/\*', r'\*/'), ("'", ''), ('--', ''),
                    (r'<!--[# \t]*?', ' *?-->'), (';', '')]:
        for nextline in (False, True):
            add(f'allowlist{comment}', allowlist.get_allowlist_regexes(comment, nextline))
    add('yaml_comment', yaml_transformer._yaml_comment_regex())
    # The two context regexes used by `verify`.
    assign = RegexBasedDetector.build_assignment_regex
    add('cos_key_id', assign(
        IbmCosHmacDetector.token_prefix,
        r'(?:access[-_]?(?:key)?[-_]?(?:id)?|key[-_]?id)', r'([a-f0-9]{32})',
    ))
    add('softlayer_username', assign(
        SoftlayerDetector.sl,
        r'(?:username|id|user|userid|user-id|user-name|name|user_id|user_name|uname)',
        r'(\w(?:\w|_|@|\.|-)+)',
    ))
    return [(name, re.compile(p, f)) for (p, f), name in found.items()]


# Characters each Python escape matches, spelled for use inside a PCRE class.
CLASS_BODY = {
    'v': r'\x0b',                   # one character in Python, any vertical space in PCRE
    's': r'\s\x1c-\x1f',            # Python also counts the four ASCII separators
    'w': r'\p{L}\p{N}_',            # PCRE also counts marks and connector punctuation
}
# With IGNORECASE, Python's `i` also matches dotted capital and dotless small i.
EXTRA_I = r'\x{130}\x{131}'
# Checked against every code point, because the lines below only sample Unicode.
CLASS_PATTERNS = [
    *(re.compile(text) for text in (r'\w', r'\W', r'\s', r'\S', r'\d', r'[^\v]', r'[\w.-]')),
    *(re.compile(text, re.IGNORECASE) for text in (r'[a-z]', r'[a-z0-9]', r'[^a-z0-9]', 'i', 'k', 's', '\u00f1')),
]


def to_pcre(pattern: re.Pattern) -> str:
    """Rewrite Python syntax whose meaning differs in PCRE."""
    text, out, i, in_class = pattern.pattern, [], 0, False
    folds, class_start = bool(pattern.flags & re.IGNORECASE), 0
    while i < len(text):
        char = text[i]
        if char == '\\':
            escape = text[i + 1]
            if escape in 'SW':
                if not in_class:
                    out.append(f'[^{CLASS_BODY[escape.lower()]}]')
                elif text[i - 1] == '[' and text.startswith(r'\S ]', i):
                    # `[\S ]`: everything except whitespace other than the space itself.
                    out[-1] = r'(?:[^\s\x1c-\x1f]| )'
                    i = text.index(']', i)
                    in_class = False
                    i += 1
                    continue
                else:
                    raise ValueError(f'\\{escape} inside a class: {text}')
            elif escape in CLASS_BODY:
                body = CLASS_BODY[escape]
                out.append(body if in_class or escape == 'v' else f'[{body}]')
            else:
                out.append(char + escape)
            i += 2
            continue
        if in_class and char == ']':
            in_class = False
            if folds and re.search('i|a-z|A-Z', ''.join(out[class_start:])):
                out.append(EXTRA_I)
        elif in_class:
            pass
        elif folds and char in 'iI':
            out.append(f'[i{EXTRA_I}]')
            i += 1
            continue
        elif char == '[':
            in_class = True
            # A `]` straight after `[` or `[^` is a literal.
            start = i
            i += 1
            if text.startswith('^', i):
                i += 1
            if text.startswith(']', i):
                i += 1
            class_start = len(out)
            out.append(text[start:i])
            continue
        out.append(char)
        i += 1
    joined = ''.join(out)
    return f'(?x){joined}' if pattern.flags & re.VERBOSE else joined


def haystack(limit: int):
    lines, seen = [], set()

    def add(line):
        if line not in seen and '\n' not in line:
            seen.add(line)
            lines.append(line)

    for line in EDGE_LINES:
        add(line)
    for folder in ('test_data', 'tests', 'testing', 'detect_secrets', 'docs'):
        for path in sorted((REF / folder).rglob('*')):
            if path.is_file() and path.suffix != '.pyc':
                try:
                    text = path.read_text(encoding='utf-8')
                except UnicodeDecodeError:
                    continue
                for line in text.split('\n'):
                    if len(line) < 20_000:
                        add(line)
    return lines[:limit] if limit else lines


def python_matches(pattern: re.Pattern, line: str):
    offsets = None
    if not line.isascii():
        offsets, total = [0], 0
        for char in line:
            total += len(char.encode())
            offsets.append(total)

    def span(match, group):
        lo, hi = match.span(group)
        if lo < 0:
            return '-'
        return f'{lo}:{hi}' if offsets is None else f'{offsets[lo]}:{offsets[hi]}'

    return [
        ' '.join(span(m, g) for g in range(pattern.groups + 1))
        for m in pattern.finditer(line)
    ]


def compare(title: str, patterns, lines) -> bool:
    CACHE.mkdir(exist_ok=True)
    pattern_file, hay_file = CACHE / 'patterns.tsv', CACHE / 'haystack.txt'
    pattern_file.write_text(''.join(
        f"{'i' if p.flags & re.IGNORECASE else '-'}\t{to_pcre(p).encode().hex()}\n"
        for _, p in patterns
    ))
    hay_file.write_bytes('\n'.join(lines).encode())
    result = subprocess.run(
        [BUILD / 'regex-probe', pattern_file, hay_file], capture_output=True, text=True,
    )
    if result.returncode:
        sys.exit(f'regex-probe failed ({result.returncode}): {result.stderr}')

    actual, problems, examples = defaultdict(list), Counter(), {}
    for row in result.stdout.split('\n'):
        kind, _, rest = row.partition(' ')
        if kind == 'M':
            index, line, spans = rest.split(' ', 2)
            actual[int(index), int(line)].append(spans)
        elif kind == 'P':
            index, what = rest.split(' ', 1)
            problems[int(index)] += 1
            examples.setdefault(int(index), what)

    compared = 0
    for i, (_, pattern) in enumerate(patterns):
        for n, line in enumerate(lines):
            want, got = python_matches(pattern, line), actual.get((i, n), [])
            compared += len(want)
            if want != got:
                problems[i] += 1
                only = sorted(set(want) ^ set(got))[:3]
                examples.setdefault(i, f'{line[:60]!r}\n      re    {want[:3]}\n'
                                       f'      blood {got[:3]}\n      differ {only}')

    for i, count in sorted(problems.items()):
        print(f'FAIL {patterns[i][0]}: {count} line(s), first: {examples[i]}')
    print(f'{title}: {len(patterns) - len(problems)}/{len(patterns)} patterns agree on '
          f'{len(lines)} lines ({compared} matches in the reference)')
    return not problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lines', type=int, default=0, help='cap the number of lines')
    args = parser.parse_args()
    check_reference()
    build('detect_secrets.regex_probe.main', 'regex-probe')

    # Unassigned code points are left out: Python 3.12 has Unicode 15.0 and Blood has 16.0.
    points = [
        chr(c) for c in range(0x110000)
        if c != 0x0A and unicodedata.category(chr(c)) not in ('Cn', 'Cs')
    ]
    blocks = [''.join(points[i:i + 256]) for i in range(0, len(points), 256)]
    classes = [(p.pattern, p) for p in CLASS_PATTERNS]
    ok = compare('classes, every assigned code point', classes, blocks)
    return 0 if compare('patterns', reference_patterns(), haystack(args.lines)) and ok else 1


if __name__ == '__main__':
    sys.exit(main())
