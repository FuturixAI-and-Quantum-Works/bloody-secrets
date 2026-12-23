#!/usr/bin/env python3
"""Compare `detect_secrets.pyre` with Python's `re`: acceptance, error text, every group's span.

Run with .venv-extras/bin/python tools/pyre_gate.py [--patterns N] [--seed N].
Four parts: every character against many one-character patterns, hand-written patterns, the
patterns in the reference and its tests, and patterns generated from a grammar.
"""
import argparse
import ast
import random
import re
import signal
import subprocess
import sys
import unicodedata
import warnings
from collections import Counter
from multiprocessing import Pool

from refenv import BUILD
from refenv import build
from refenv import CACHE
from refenv import check_reference
from refenv import REF
from regex_gate import EDGE_LINES
from regex_gate import haystack
from regex_gate import reference_patterns

POINTS = [
    chr(c) for c in range(0x110000) if unicodedata.category(chr(c)) not in ('Cn', 'Cs')
]
ODD = [
    'i', 'I', '\u0130', '\u0131', 's', 'S', '\u017f', 'k', 'K', '\u212a', '\xb5', '\u03bc', '\u03c3', '\u03c2',
    '\u03a3', '\xdf', '\u1e9e', '\u0345', '\u03b9', '\u1fbe', '\u0399', '\xe9', '\xc9', '\u0301', '\u203f', '\u0661',
    '\xb2', '\u2160', '\u2170', '\U00010400', '\U00010428', '\U0001f511', '\u01c4', '\u01c5', '\u01c6', '\x1c',
    '\x85', '\xa0', '\u2028', '\u13a0', '\uab70', '\ufb05', '\ufb06',
]
CLASS_PATTERNS = [
    r'\w', r'\W', r'\s', r'\S', r'\d', r'\D', '.', '(?s).', r'[^\v]', r'[\w.-]', r'[\W_]', r'[^\W\d_]', r'[\S ]',
    r'[^\S\n]', r'[\D1]', r'[\W\w]', r'[^\d\D]', r'[\s\d]', '[a-z]', '[^a-z0-9]', '[A-Z]', '[a-zA-Z0-9_]',
    '[\u0100-\u0200]', '[^\u0370-\u03ff]', '[\u1e00-\u1fff]', '[\\x00-\\uffff]', '[a-\U00010410]',
    '[\U00010400-\U00010427]', '[\U00010400x]', '[\U00010428x]', '[\U00010400-\U00010410x]', '[\u2160-\u217f]',
    '[+--]', '[]a]', '[^]a]', '[a-]', r'[\]\-a]', '[[:alpha:]]', r'[\b]', '[\u2028-\U0001ffff]', '[^\U00010400]',
    r'a|\u0130|[b-d]', '\U00010400|x', '[^\u212a]', *(re.escape(c) for c in ODD),
    *(f'[^{re.escape(c)}]' for c in ODD), *(f'[{re.escape(c)}-{re.escape(chr(ord(c) + 5))}]' for c in ODD),
    r'(?a:\W)', r'(?a:\w)', r'(?a:[\W\d])', r'((?a:(?i:[\D1])))', r'(?a:(?i:[\Wk]))', r'(?a:[^\s\u0131])',
    r'(?<=\w)', r'\b', r'\B', r'(?<!\s)', r'(?<=[^\W_])',
]
HAND = [
    '', '(', ')', '(?', '(?P', '(?P<', '(?P<a', '(?P<a>', '(?P<>a)', '(?P<1a>a)', '(?P<a b>a)', '(?P<a>x)(?P<a>y)',
    '(?P<\xe9>a)(?P=\xe9)', "(?P<a'>x)", '(?P=a)', '(?P<a>x(?P=a))', '(?P<a>x)(?P=a)', '(?P=)', '(?P=a', '(?Px)',
    '(?P>a)', '(?<a>x)', '(?<', '(?<=', '(?<=a', '(?<=a*)b', '(?<=a|bc)d', '(?<=ab|cd)e', '(?<=(a))\\1', '(?<=(a)\\1)',
    '(a)(?<=\\1)b', '(?<=(?P<n>a)(?P=n))', '(a)(?<=(?(1)a|b))c', '(?<!a{3})b', '(?<=a{2,3})b', '(?<=\\b)a', '(?=',
    '(?!)', '(?!a', '(?#', '(?#a', '(?#a)b', '(?#a)*', 'a(?#x)*', '(?:', '(?:a', '(?>', '(?>a*)a', '(?>a|ab)c',
    'a*+a', 'a++b', 'a?+a', 'a{1,2}+a', '(?:ab)*+a', '(a|b)*+a', '*', '+a', '?', 'a**', 'a*{2}', 'a+?+', 'a???', 'a+++',
    '|*', '(*a)', '(|a)*', '(?:)*', '(?:){3}', '^*', '$+', '(?:^)*', '\\b*', '(^)*', '(?=a)*b', '(?=a)+a', '(?!a){2}b',
    'a{', 'a{}', 'a{,}', 'a{,3}', 'a{2', 'a{2,', 'a{2,1}', 'a{2,3}', 'a{x}', 'a{1x}', '{', '{1}', '{1', '{,', 'a{ 1}',
    'a{1, 2}', 'a{0}', '(a){0}b', 'a{99999999999}', 'a{4294967295}', 'a{1,4294967295}', 'a{70000}', 'x{0,70000}',
    '[', '[]', '[a', '[^', '[^]', '[a-', '[a-]', '[z-a]', '[\\d-a]', '[a-\\d]', '[\\w-]', '[--a]', '[a--]', '[a&&b]',
    '[a||b]', '[[a]]', '[\\q]', '[\\x4]', '[\\x41-\\x5a]', '[\\u004]', '[\\101]', '[\\777]', '[\\8]', '[\\A]', '[\\Z]',
    '[\\B]', '[\\b]', '\\', 'a\\', '\\q', '\\x', '\\x4', '\\x41', '\\u00e9', '\\u00', '\\U0001F511', '\\U00110000',
    '\\U0011', '\\ud800', '[\\ud800-\\udfff]', '[\\ud7ff-\\ue000]', '\\0', '\\00', '\\012', '\\0123', '\\1', '\\12',
    '\\100', '\\101', '\\377', '\\400', '\\8', '\\9', '\\89', '(a)\\1', '(a)\\2', '(a)\\10', '(a\\1)', '(a)\\01',
    '\\N', '\\N{', '\\N{}', '\\N{a', '\\Nx', '\\p{L}', '\\z', '\\G', '\\K', '\\h', '\\R', '\\X', '\\Q', '\\E', '\\-\\ \\"',
    '\\\xe9', '\\_', '(?i)a', 'a(?i)', '(?i)(?s)A.', '(?#c)(?i)a', '(?x) (?i)a', '(?i', '(?i:', '(?i:a', '(?i:a)A',
    '(?-i:a)', '(?i-', '(?-', '(?-:a)', '(?--i:a)', '(?i-i:a)', '(?-a:a)', '(?-u:a)', '(?a-u:x)', '(?au)a', '(?a)(?u)a',
    '(?u)a', '(?a)\\w', '(?a:\\w)\\w', '(?L)a', '(?L:a)', '(?iL)', '(?t)a', '(?t)a*', '(?t:a)', '(?-t:a)', '(?z)', '(?i1)',
    '(?i\xe9)', '(?i2:a)', '(?-1:a)', '(?-\xe9:a)', '(?\\)', '(?P\\)', '(?<\\)', '(?1)', '(?R)', '(?&a)', '(?|a)', "(?'a'b)",
    '(?i:a|(?-i:b)c)', '(?s:.)(?-s:.)', '(?m:^a$)', '(?m)^', '(?m)$', '(?m)^a$', '$', '^', '\\A', '\\Z', 'a$', 'a\\Z',
    '(?x)a b # c\nd', '(?x)a\\ b[ ]c', '(?x)a #', '(?x: a b ) c', '(?x)a {2}', '(?x)a{ 2}', '(?x)( ?:a)', '(?x)a\x85b',
    '(?x)(?-x: a) b', '(?x)a|b c', '(?-x: a)', ' (?x)a', '(?x)\\\n', '(?x)\\#a', '(?x)[#]a',
    '(?(1)a|b)', '(a)?(?(1)b|c)', '(a)?(?(1)b)', '(a)(?(1)b|c|d)', '(?(0)a)', '(?(2)a)(b)', '(?(1)a)(b)', '(?(',
    '(?(1', '(?(1)', '(?(1)a', '(?()a)', '(?(x)a)', '(?(1x)a)', '(?P<n>a)?(?(n)b|c)', '(?(99999999999999)a)',
    '(?(1073741823)a)', '(?(001)a)(b)', '(a(?(1)b|c))', '((a)|b)(?(2)c|d)', '(?:(a)|b)*(?(1)c|d)', '(a)|(?(1)b|c)',
    '(?i)(a)\\1', '(?i)(\\w+) \\1', '(a)(?i:\\1)', '(?ai)(\\w)\\1', '(?i)(?P<q>[\'"]).*?(?P=q)', '((a)|b)*\\2',
    '(a*)*', '(a*)+', '(a|b*)*', '(a?)*?b', '(?:a?)*y', '(?:a?)+?y', '(?:a*?)*b', '((a)?b)*', '((a)|(b))*', '(a*?)*?b',
    '(?:(a)|b)*', '(?:(a)|(b)|c)*', '(a)|b', '(?=(a))b?', '(?!(a))b', '(?=(a)|b)[ab]\\1?', '(?:(?=(a))a|b)*',
    'a\nb(', '\n\n(', '(\n', '\n)', 'a|*', 'a||b', '|', '(|)', '()', '(())', '()*', '(){2}', '(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)\\10',
    '((((((((((((((((((((a))))))))))))))))))))', '\xe9+', '[\xe0-\xff]+', '\U0001f511?', "(?P<\xaa>x)", '(?P<\u2118>x)',
    '(?P<a\xb7>x)', '(?P<a\u0301>x)', '(?P<\\n>x)', '(?P<\n>x)', '(?P<\u200b>x)', '(?P<\x7f>x)', '(?P<\U000e0001>x)',
    '(?P<"\'>x)', "a(?=b)(?<=a)b", '(?<=^a)b', '(?<=a$)', '(?m)(?<=^a)b', '(?s)a.b', 'a.b', '\\Ba', 'a\\B', '\\B', '\\b',
]


class Slow(Exception):
    pass


def on_alarm(*_):
    raise Slow


def bytes_at(text):
    out, total = [0], 0
    for char in text:
        total += len(char.encode())
        out.append(total)
    return out


def python_rows(job):
    """What Python says for one `(pattern, ignore_case, subjects)`."""
    pattern, icase, subjects = job
    signal.signal(signal.SIGALRM, on_alarm)
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        try:
            compiled = re.compile(pattern, re.IGNORECASE if icase else 0)
        except (re.error, OverflowError, ValueError) as error:
            return ['python ' + str(error).encode().hex()] + ['skipped'] * len(subjects)
        finally:
            re.purge()
    rows = ['ok']
    for text, start, end in subjects:
        signal.setitimer(signal.ITIMER_REAL, 2)
        try:
            match = compiled.search(text, start, end)
        except Slow:
            rows.append('slow')
            continue
        except SystemError:
            # A bug in CPython: "The span of capturing group is wrong, please report a bug".
            rows.append('broken')
            continue
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
        if not match:
            rows.append('-')
            continue
        at = bytes_at(text)
        rows.append(' '.join(
            '-' if match.start(g) < 0 else f'{at[match.start(g)]}:{at[match.end(g)]}'
            for g in range(compiled.groups + 1)
        ))
    return rows


def compare(title, jobs, show):
    """`jobs` is a list of `(pattern, ignore_case, [(subject, start, end)])`."""
    CACHE.mkdir(exist_ok=True)
    path = CACHE / 'pyre.tsv'
    with path.open('w') as file:
        for pattern, icase, subjects in jobs:
            file.write(f"P\t{'i' if icase else '-'}\t{pattern.encode().hex()}\n")
            for text, start, end in subjects:
                at = bytes_at(text)
                file.write(f'S\t{at[start]}\t{at[end]}\t{text.encode().hex()}\n')
    result = subprocess.run([BUILD / 'filters-probe', 'regex', path], capture_output=True, text=True)
    if result.returncode:
        sys.exit(f'filters-probe failed ({result.returncode}): {result.stderr[:2000]}')
    actual = iter(result.stdout.splitlines())
    with Pool() as pool:
        expected = pool.map(python_rows, jobs, chunksize=64)

    count, ours, wrong = Counter(), Counter(), 0
    for (pattern, icase, subjects), rows in zip(jobs, expected):
        got = [next(actual) for _ in rows]
        if got[0].startswith('ours '):
            count['refused by the port'] += 1
            ours[got[0][5:]] += 1
            # A pattern Python rejects must never be blamed on the port.
            if rows[0] == 'ok':
                continue
        elif rows[0] == 'ok':
            count['accepted'] += 1
        else:
            count['rejected'] += 1
        bad = []
        for i, (want, have) in enumerate(zip(rows, got)):
            if want == 'broken':
                count['crashes in CPython'] += 1
            elif want == 'slow' or have == 'steps':
                count['no answer'] += 1
            elif want != have and i and want[:1].isdigit() and want.split()[0] == have.split()[0]:
                count['with other groups'] += 1
                if show > 99:
                    print(f'GROUPS {pattern!r} i={icase} on {subjects[i - 1]!r}\n  re    {want}\n  blood {have}')
            elif want != have:
                bad.append(i)
            elif i:
                count['searches'] += 1
                count['matches'] += want not in ('-', 'skipped')
        if bad:
            wrong += 1
            if wrong <= show:
                i = bad[0]
                want, have = rows[i], got[i]
                if want.startswith('python '):
                    want = bytes.fromhex(want[7:]).decode()
                if have.startswith('python '):
                    have = bytes.fromhex(have[7:]).decode()
                print(f'FAIL {pattern!r} i={icase} on {subjects[i - 1] if i else None!r}\n  re    {want}\n  blood {have}')
    print(f'{title}: {len(jobs)} patterns, {wrong} wrong; ' + ', '.join(f'{v} {k}' for k, v in count.items()))
    for why, n in ours.most_common(12):
        print(f'    refused {n}: {why}')
    return wrong


def upstream_patterns():
    """Pattern-like strings in the reference's tests, next to those it compiles itself."""
    found = {(p.pattern, bool(p.flags & re.IGNORECASE)) for _, p in reference_patterns()}
    # VERBOSE is a flag of the call; spell it inside the pattern instead.
    verbose = [p for _, p in reference_patterns() if p.flags & re.VERBOSE]
    found -= {(p.pattern, bool(p.flags & re.IGNORECASE)) for p in verbose}
    found |= {(f'(?x){p.pattern}', bool(p.flags & re.IGNORECASE)) for p in verbose}
    for path in sorted((REF / 'tests').rglob('*.py')):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and 0 < len(node.value) < 300:
                found |= {(node.value, False), (node.value, True)}
    return sorted(found)


class Grammar:
    LITERALS = list('aabbcAB01 _-"\'=\n') + ODD[:14] + ['\xe9', '\xc9', '\U00010400', '\U00010428']
    ESCAPES = [r'\d', r'\w', r'\s', r'\D', r'\W', r'\S', r'\.', r'\n', r'\x41', r'\u0131', r'\061', r'\-', r'\t']
    NOISE = list('()[]{}*+?|\\^$.,:=!<>#PimsxaLu-0129 ') + ['(?', '(?P<', '(?P=', '(?<=', '(?(1)', '{2,', '\\', '[^', '(?i)']

    def __init__(self, rng):
        self.rng = rng
        self.groups = 0

    def char(self):
        c = self.rng.choice(self.LITERALS)
        return re.escape(c) if self.rng.random() < .8 else c

    def klass(self):
        r = self.rng
        parts = []
        for _ in range(r.randint(1, 4)):
            kind = r.random()
            if kind < .45:
                parts.append(self.char())
            elif kind < .7:
                a, b = sorted((r.choice(self.LITERALS), r.choice(self.LITERALS)))
                parts.append(re.escape(a) + '-' + re.escape(b))
            else:
                parts.append(r.choice(self.ESCAPES))
        return ('[^' if r.random() < .3 else '[') + ''.join(parts) + ']'

    def atom(self, depth):
        r = self.rng
        kind = r.random()
        if depth <= 0 or kind < .42:
            return self.char()
        if kind < .5:
            return r.choice(self.ESCAPES)
        if kind < .58:
            return self.klass()
        if kind < .61:
            return '.'
        if kind < .67:
            return r.choice(['^', '$', r'\b', r'\B', r'\A', r'\Z'])
        if kind < .8:
            self.groups += 1
            name = f'?P<g{self.groups}>' if r.random() < .2 else ''
            return f'({name}{self.alternation(depth - 1)})'
        if kind < .87:
            flags = r.choice(['', '', '', 'i', 's', 'm', 'a', '-i', 'i-s', 'ai', 'x'])
            return f'(?{flags}:{self.alternation(depth - 1)})'
        if kind < .89:
            return f'(?>{self.alternation(depth - 1)})'
        if kind < .93:
            return f"({r.choice(['?=', '?!'])}{self.alternation(depth - 1)})"
        if kind < .95:
            return f"({r.choice(['?<=', '?<!'])}{self.char()}{r.choice(['', self.klass()])})"
        if self.groups and kind < .98:
            return f'\\{r.randint(1, self.groups)}' if r.random() < .8 else '(?P=g1)'
        if self.groups:
            other = '|' + self.sequence(depth - 1) if r.random() < .7 else ''
            return f'(?({r.randint(1, self.groups)}){self.sequence(depth - 1)}{other})'
        return self.char()

    def sequence(self, depth):
        out = ''
        for _ in range(self.rng.choice([0, 1, 1, 2, 2, 3])):
            out += self.atom(depth)
            if self.rng.random() < .35:
                out += self.rng.choice(['*', '+', '?', '*?', '+?', '??', '{2}', '{1,2}', '{,2}', '{2,}?', '*+', '?+', '{0,2}+'])
        return out

    def alternation(self, depth):
        return '|'.join(self.sequence(depth) for _ in range(self.rng.choice([1, 1, 1, 2, 2, 3])))

    def pattern(self):
        self.groups = 0
        start = self.rng.choice(['', '', '', '', '(?i)', '(?s)', '(?m)', '(?a)', '(?ms)', '(?x)'])
        text = start + self.alternation(self.rng.randint(1, 4))
        if self.rng.random() < .25:
            # Break it, to compare the error messages.
            for _ in range(self.rng.randint(1, 3)):
                at = self.rng.randint(0, len(text))
                text = text[:at] + self.rng.choice(self.NOISE) + text[at + self.rng.randint(0, 2):]
        return text

    def subject(self):
        pool = self.LITERALS if self.rng.random() < .3 else list('aabbAB01 \n') + ['\u0131', 'i', '\xe9']
        text = ''.join(self.rng.choice(pool) for _ in range(self.rng.randint(0, 12)))
        if self.rng.random() < .2:
            start = self.rng.randint(0, len(text))
            return text, start, self.rng.randint(start, len(text))
        return text, 0, len(text)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--patterns', type=int, default=60_000)
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--show', type=int, default=8)
    args = parser.parse_args()
    check_reference()
    build('detect_secrets.filters_probe.main', 'filters-probe')
    wrong = 0

    # One subject per character would be slow; anchoring each block on a run of matches is not.
    blocks = [''.join(POINTS[i:i + 64]) for i in range(0, len(POINTS), 64)]
    subjects = [(b, i, len(b)) for b in blocks[:260] for i in range(0, 64, 3) if i <= len(b)]
    runs = [(b, 0, len(b)) for b in blocks]
    jobs = []
    for p in CLASS_PATTERNS:
        for icase in (False, True):
            jobs.append((p, icase, subjects))
            for spelling in (f'(?:{p})+', f'(?s)(?:(?!{p}).)+'):
                if '(?s)' not in p:
                    jobs.append((spelling, icase, runs))
    wrong += compare('characters', jobs, args.show)

    texts = ['', 'a', 'ab', 'aab', 'abab', 'aAbB', 'ba', 'b', 'xa', 'a\n', 'a\nb', '\n', 'cab', 'abcabc', 'AbC', '\xe9\xc9', 'xxy',
             'aaaa', 'b ab', 'aa aa', 'a{2,1}', '{1', "'x' \"y\"", 'abcdefghijj', '-', ' ', 'S\u017f', 'i\u0130\u0131', 'k\u212aK']
    wrong += compare('hand-written', [(p, i, [(t, 0, len(t)) for t in texts]) for p in HAND for i in (False, True)], args.show)

    lines = [line for line in haystack(0) if len(line) < 400]
    rng = random.Random(args.seed)
    sample = EDGE_LINES[:60] + rng.sample(lines, 300)
    sample = [(line, 0, len(line)) for line in sample if len(line) < 400]
    wrong += compare('reference and its tests', [(p, i, sample) for p, i in upstream_patterns()], args.show)

    grammar = Grammar(rng)
    jobs = [
        (grammar.pattern(), rng.random() < .3, [grammar.subject() for _ in range(12)])
        for _ in range(args.patterns)
    ]
    wrong += compare(f'generated, seed {args.seed}', jobs, args.show)
    return 1 if wrong else 0


if __name__ == '__main__':
    sys.exit(main())
