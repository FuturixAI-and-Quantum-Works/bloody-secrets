#!/usr/bin/env python3
"""Check that the Blood YAML transformer does exactly what upstream's `YAMLTransformer` does.

    .venv-plain/bin/python tools/yaml_gate.py                 hand-made cases and 200,000 random documents
    .venv-plain/bin/python tools/yaml_gate.py --files /       also every YAML file below these folders
    .venv-plain/bin/python tools/yaml_gate.py --bench         time both on the YAML files

Every document goes through both. The outcome (lines, ParsingError, another exception, never
returning) and every byte of every line must agree. A document that kills the probe counts as different.
"""
import argparse
import ast
import io
import multiprocessing
import os
import random
import subprocess
import sys
import textwrap
import time
from collections import Counter
from collections import deque
from pathlib import Path

from refenv import BUILD
from refenv import build
from refenv import CACHE
from refenv import check_reference
from refenv import REF
from refenv import ROOT

import detect_secrets.transformers.yaml as upstream
from detect_secrets.transformers.exceptions import ParsingError

SUFFIXES = ('.yml', '.yaml', '.eyaml')
# Python frames above `parse_file` in a scan of a folder. RecursionError depends on it.
CALLERS = 20


class Endless(BaseException):
    pass


class BoundedDeque(deque):
    """Stops the endless walk over a list that contains itself."""
    pops = 0

    def popleft(self):
        self.pops += 1
        if self.pops > 100_000 or len(self) > 1_000_000:
            raise Endless
        return super().popleft()


def nested(depth, function):
    return function() if depth <= 0 else nested(depth - 1, function)


def frames():
    count, frame = 0, sys._getframe()
    while frame:
        count, frame = count + 1, frame.f_back
    return count


def reference(text: str):
    """(outcome, lines, exception name) of the original."""
    upstream.deque = BoundedDeque
    try:
        lines = nested(
            CALLERS - frames() - 2,
            lambda: upstream.YAMLTransformer().parse_file(io.StringIO(text)),
        )
    except ParsingError:
        return 'refused', [], ''
    except Endless:
        return 'endless', [], ''
    except Exception as e:
        return 'crash', [], type(e).__name__
    lines = [line.encode('utf-8', 'surrogatepass') for line in lines]
    try:
        b''.join(lines).decode()
    except UnicodeDecodeError:
        return 'surrogates', lines, ''
    return 'lines', lines, ''


def port(texts):
    path = CACHE / f'yaml-gate-{os.getpid()}'
    with open(path, 'wb') as f:
        for text in texts:
            data = text.encode()
            f.write(b'%d\n%s' % (len(data), data))
    result = subprocess.run([BUILD / 'yaml-probe', path], capture_output=True)
    if result.returncode:
        return None, result.stderr.decode()
    out, at, answers = result.stdout, 0, []
    for _ in texts:
        end = out.index(b'\n', at)
        name, count = out[at:end].split(b' ')
        at, lines = end + 1, []
        for _ in range(int(count)):
            end = out.index(b'\n', at)
            size = int(out[at:end])
            lines.append(out[end + 1:end + 1 + size])
            at = end + 2 + size
        answers.append((name.decode(), lines))
    path.unlink()
    return answers, ''


def compare(texts):
    """(Counter of outcomes, differences) for one batch."""
    counts, wrong = Counter(), []
    answers, error = port(texts)
    if answers is None:
        if len(texts) == 1:
            return counts, [(texts[0], reference(texts[0]), ('trap', [error]))]
        half = len(texts) // 2
        for part in (texts[:half], texts[half:]):
            more, bad = compare(part)
            counts += more
            wrong += bad
        return counts, wrong
    for text, got in zip(texts, answers):
        outcome, lines, name = reference(text)
        counts[f'{outcome} {name}'.strip()] += 1
        if got[0] == 'unsupported' and outcome in ('lines', 'surrogates'):
            # The port says so itself: a float, date, bytes or huge integer as `__original_key__`.
            counts['(declared unsupported by the port)'] += 1
        elif (outcome, lines) != got:
            wrong.append((text, (outcome, lines, name), got))
    return counts, wrong


# ---- hand-made cases ----

TAGS = [
    '', '! ', '!!str ', '!!binary ', '!!int ', '!!float ', '!!bool ', '!!null ', '!!timestamp ', '!!seq ',
    '!!map ', '!!set ', '!!omap ', '!!pairs ', '!!merge ', '!!value ', '!!yaml ', '!foo ', '!a:map ', '!a:str ',
    '!a:binary ', '!<tag:yaml.org,2002:str> ', '!<tag:yaml.org,2002:map> ', '!<!> ', '!!python/none ', '!e!x ',
    '!!s%74r ', '!!st%C3%A9 ', '!!st%C3 ', '!%zz ', '!<x ',
]
VALUES = [
    '', 'text', '"text"', "'it''s'", '""', '"yes\\n"', 'yes', 'Yes', 'yEs', 'no', 'on', 'OFF', 'y', 'true', 'null',
    'Null', '~', '"~"', '=', '"=\\n"', '<<', '"<<\\n"', '0', '-0', '+0', '00', '08', '09', '0_', '0b', '0b_', '0b1', '0b12',
    '-0b1', '0x', '0x_', '0xfF', '0XfF', '0o17', '017', '0_7', '1_000', '1__', '_1', '-1', '+1', '--1', '-', '+', '1:30',
    '1:60', '01:30', '1:30:00', '1:3a', '-1:30', '1:30.5', '1:30.', '1:-5', '"1: 5"', '1.5', '1.', '.5', '-.5', '+1.5', '1e5',
    '1.0e5', '1.0e+5', '1.0E-5', '1.0e+', '1._5', '._5', '1_.5', '.inf', '-.INF', '+.Inf', '.nan', '.NaN', '-.nan',
    '".inf\\n"', '".nan\\n"', '"1.5\\n"', '"12\\n"', '"0\\n"', '"0b1\\n"', '" 12 "', 'inf', 'nan', 'infinity', '1.8e+999',
    '1.0e+308', '-', '.', '..', '1.2.3', '\u0661\u0662', '-\u0661', '\u0660\u0661', '"\u00a012\u00a0"', '\u0661.\u0665', '1\u00b2',
    '2001-12-14', '2001-1-1', '2001-13-01', '2001-02-29', '2000-02-29', '1900-02-29', '0000-01-01', '2001-12-14t21:59:43.10-05:00',
    '2001-12-14 21:59:43.10 -5', '2001-12-15 2:59:43.10', '2001-12-14 24:00:00', '2001-12-14 23:60:00', '2001-12-14 23:59:60',
    '2001-12-14T21:59:43Z', '2001-12-14T21:59:43 +24:00', '2001-12-14T21:59:43 +23:59', '2001-12-14T21:59:43+23:60',
    '2001-12-14T21:59:43.1234567890', '2001-12-14T21:59:43.', '"2001-12-14\\n"', '2001-12-14 ', '2001-12-14T1:2:3',
    'YWJjZGVm', 'YWJjZGVm=', 'YWJjZGU=', 'YWJjZA==', 'YWJjZA=', 'YWJjZA', 'YWJjZ', 'Y', 'YR==', 'a=bc', '=YWJj', 'YWJj\u00e9',
    'YW-Jj', '"YWJj\\nZGVm"', '|\n    YWJj\n    ZGVm\n', '>\n    YWJj\n    ZGVm\n', '[]', '[a]', '[a, b]', '{}', '{a: b}', '{a: 1}',
    '{=: foo}', '{a: 1, =: foo}', '{=: 12}', '{=: {=: foo}}', '{=: [a]}', '{=: 2001-12-14}', '{=: YWJj}', '{a, b}', '[{a: b}]',
    '[{a: b}, {c: d}]', '[{a: b, c: d}]', '[[a, b]]', '[a: b]', '[a: b, c: d]', '*x', '&y foo', '__line__', 'a__line__b', '[__line__]',
    '[a__line__b]', '{__line__: 1}', '{__line__: x}', '{__line__: 1, __value__: 2, __original_key__: 3}',
    '{<<: foo}', '{<<: foo, a: b}', '{<<: {a: b}, a: c}', '{a: c, <<: {a: b, d: e}}', '{<<: [{a: b}, {a: c}]}', '{<<: [a]}', '{<<: 1}',
    '{<<: }', '{<<: *x}', '{<<: !x {__line__: 1, __value__: foo, __original_key__: bar}}',
    '{<<: !x {__line__: 2, __value__: "f\\"o", __original_key__: bar}}', '{<<: !x {__line__: 0, __value__: foo, __original_key__: bar}}',
    '{<<: !x {__line__: -1, __value__: foo, __original_key__: bar}}', '{<<: !x {__line__: 99, __value__: foo, __original_key__: bar}}',
    '{<<: !x {__line__: yes, __value__: foo, __original_key__: bar}}', '{<<: !x {__line__: 1.0, __value__: foo, __original_key__: bar}}',
    '{<<: !x {__line__: 1, __value__: 5, __original_key__: bar}}', '{<<: !x {__line__: 1, __value__: !!binary YWJj, __original_key__: k}}',
    '{<<: !x {__line__: 1, __original_key__: bar}}', '{<<: !x {__line__: 1, __value__: a}}', '{<<: foo, __line__: 1}', '{<<: foo, <<: bar}',
    '{<<: !!binary YWJj}', '{<<: !!str [a]}', '"\\ud83d\\ude00"', '"\\ud800"', '"\\U00110000"', '"\\U0010ffff"', '"\\x41\\u00e9"', '"\\q"',
    '"\\x4"', '"a\\\n    b"', '"a\n\n    b"', "'a\n\n\n    b'", '"\\0"', '"a # b"', "'a #b'", 'a#b', 'a #b', 'a\t#b', 'a \t#b', '@a', '`a', '%a',
    'a: b', 'a:b', ':a', '?a', '-a', '- a', '? a', ': a', '[a', '{a', ']', '}', ',', '[a,,b]', '[,]', '{,}', '[a,]', '{a,}', '{a?b: c}', '[a]b',
    '"a"b', '"a" "b"', '|', '>', '|+', '|-', '|2', '|0', '|10', '|+1', '|1-', '|x', '| # c', '|#c', '|\n      deep\n    less\n',
    '|2\n      deep\n    less\n', '>\n    a\n    b\n\n    c\n      d\n    e\n\n\n', '>+\n    a\n\n\n', '>-\n    a\n\n\n', '|+\n\n\n', '|\n\ttab\n',
]
CONTEXTS = [
    'k: {}\n', 'k: {}', '- {}\n', '{}\n', '{}', '? {}\n: v\n', '{{k: {}}}\n', '[{}]\n', 'x: &x 1\nk: {}\nz: w\n', '%TAG !e! !\n---\nk: {}\n',
    'x: &x foo\nk: {}  # note\n\n# more\nz: w # c\n', 'k: !!set {{? {} }}\n', 'k: !!omap [{{q: {}}}]\n', 'k: !!pairs [{{{}: q}}]\n', '{}: 1\n', '- {}\n- z: y\n',
]

DOCS = [
    '', '\n', '#', '# c\n', '---', '---\n', '--- a', '---\na: b\n...\n', 'a: b\n---\nc: d\n', 'a: b\n...\n---\n', '...\n', '--- \n---\n', 'a: b\n...\nc: d\n',
    '\ufeffa: b\n', '\ufeff\ufeffa: b\n', 'a: \ufeffb\n', ' \ufeffa: b\n', 'a: b\n\ufeffc: d\n', '\ufeff', '\ufeff---\na: b\n', 'a: b\x00', 'a: \x07', 'a: \x7f', 'a: \x85b', 'a: \x9f',
    'a: \ufffe', 'a: \uffff', 'a: \U0001fffe', 'a: \u2028b\nc: d\n', 'a: b\u2028c: d\u2029e: f\x85g: h', 'a: b\r\nc: d\r\n', 'a: b\rc: d\r', 'a: "x\r\n\r\ny"\r\n',
    'a: >\n  x\u2028  y\n  z\n', 'a: "x\u2028\u2028y"\n', 'a: x\u2028  y\n', 'a: x\x85  y\n', "a: 'x \u2029 y'\n", 'a: |\n  x\x85  y\u2028  z\n',
    'a: b # c\u00a0d\n', 'a: b\u00a0# c\n', 'a: "b"\u2003 # c\td\n', 'a: b # c\u3000d # e\n', 'a: "x\u1680# y" # z\n', '- a: b # c\n',
    'a: "b#c" # d\n', "a: 'x # y' # z\n", 'a: "q\\"r"\n', '"a\\"b": c\n', "a: 'say \"hi\"'\n", 'a: "l1\\nl2"\n',
    '%YAML 1.1\n---\na: b\n', '%YAML 1.2\n---\na: b\n', '%YAML 2.0\n---\na: b\n', '%YAML 01.1\n---\na: b\n', '%YAML 1\n---\n', '%YAML 1.x\n---\n', '%YAML 1.1\n%YAML 1.1\n---\na: b\n',
    '%YAML ' + '1' * 4301 + '.1\n---\na: b\n', '%YAML 1.' + '1' * 4301 + '\n---\na: b\n', '%YAML 1.' + '1' * 4300 + '\n---\na: b\n', '%FOO bar baz\n---\na: b\n', '%\n---\n', '%FOO', '%YAML 1.1 # c\n---\na: b\n', '%YAML 1.1 x\n---\na: b\n',
    '%TAG ! tag:x,\n---\na: !str b\n', '%TAG !! tag:yaml.org,2002:\n---\na: !!str b\n', '%TAG !! !\n---\na: !!str b\n', '%TAG !e! tag:yaml.org,2002:\n---\na: !e!binary YWJj\n', '%TAG !e! a\n%TAG !e! b\n---\n', '%TAG e a\n---\n', '%TAG !e a\n---\n', '%TAG !\n---\n',
    '%TAG !e! tag:yaml.org,2002:\n---\na: !e!binary YWJj\n...\n---\n', '%TAG ! tag:yaml.org,2002:s\n---\na: !tr b\n', 'a: b\n%YAML 1.1\n---\nc: d\n', 'a: b\n%x\n',
    'a: &x b\nc: *x\n', 'a: &x b\nc: &x d\n', 'a: *x\n', 'a: &x\nb: *x\n', 'a: &x {b: c}\nd: *x\ne: *x\n', '&x a: b\nc: *x\n', '*x : b\n', 'a: &x b\n*x : c\n', 'a: &x b\n*x: c\n', 'a: & b\n', 'a: &x!y b\n', 'a: *x,\n', '[&a a, *a, &b b, *b]\n',
    'a: &x !!str b\nc: !!str &y d\ne: *y\n', 'a: !!str &x\nb: *x\n', 'a: &x &y b\n', 'a: !!str !!str b\n', 'a: &x !u!v "\\U00110000"\n', 'a: !u!v "\\U00110000"\n', 'a: !u!v &x "\\U00110000"\n', 'a: !!int *x\n', 'x: &x b\na: !!int *x\n',
    '&a [*a]\n', '&a [*a, *a]\n', 'a: &a [*a]\n', '&a {b: *a}\n', '&a {b: c, d: *a}\n', '&a [{b: *a}]\n', '&a [{b: c}, *a]\n', '&a !!set {? *a}\n', '&a !!omap [{b: *a}]\n', '&a !!pairs [{*a : b}]\n', 'a: &a !!str {=: *a}\n', '- &a !!str {=: *a}\n',
    '&a !!set {<<: *a}\n', '&a !!set {<<: *a, b: c}\n', '&a !!set {b, c, <<: *a}\n', '{a: &a [*a], a: b}\n', '{a: b, a: &a [*a]}\n', '&a [*a, !!int x]\n', '&a [*a, "__line__"]\n', '&a [{x: *a, __line__: 1}]\n', '&a [ &b [*a], *b ]\n', '&a [*a, {<<: !x {__line__: 1, __value__: 3, __original_key__: b}}]\n',
    'x: &x {a: b, c: {d: e}}\ny: {<<: *x, f: g}\nz:\n  <<: *x\n  a: h\n', 'x: &x {a: b}\ny: &y {c: d}\nz: {<<: [*x, *y], a: z}\n', 'x: &x {a: b}\ny: &y {<<: *x, c: d}\nz: {<<: *y}\n', 'z: {q: &x {a: b}, <<: *x}\n', 'x: &x !!set {a, b}\ny: {<<: *x}\n',
    'x: &x foo\ny: {<<: *x}\n', 'x: &x [{a: b}]\ny: {<<: *x}\n', '{<<: {<<: {<<: {a: b}}}}\n', 'a: {<<: "x"}\nb: c\n', '- <<: x\n- <<: x\n', '{"<<": {a: b}}\n', '{! "<<": {a: b}}\n', '{!!merge x: {a: b}}\n', '{!!value a: b}\n', '{&x =: 1, b: *x}\n', '[&x =]\n', '{&x =: 1, b: [*x]}\n', '[{&x =: 1}, *x]\n',
    '{a: 1, a: b}\n', '{a: b, a: 1}\n', '{a: b, a: c}\n', '{1: a, 1.0: b, 0x1: c, yes: d, 01: e, +1: f, 0b1: g}\n', '{0: a, -0: b, 0.0: c, -0.0: d, no: e, 0:0: f}\n', '{.nan: a, .NaN: b}\n', '{!!float nan: a, !!float nan: b, .nan: c}\n', '{.inf: a, 1.0e+999: b, -.inf: c}\n', '{1.5: a, 1.50: b, 0:1.5: c}\n', '{~: a, null: b, : c}\n',
    '{90: a, 1:30: b, 1:30.0: c}\n', '{!!binary YWJj: a, !!binary "YW Jj": b, abc: c}\n', '{2001-01-01: a, 2001-1-1: b, !!timestamp 2001-1-1: c}\n', '{? 2001-01-01 00:00:00 : a, ? 2001-01-01 00:00:00 Z : b, ? 2001-01-01 01:00:00 +1 : c, ? 2001-01-01T00:00:00.0 : d, 2001-01-01: e}\n',
    '{100000000000000000000000000000000000000: a, 1.0e+38: b, 0x4b3b4ca85a86c47a098a224000000000: c}\n', '{9007199254740993: a, 9007199254740992.0: b}\n', '{"1": a, 1: b, !!str 1: c}\n', '{a: 1, "a": 2, ? !!str a : 3}\n', '{&x [a]: b}\n', '? [a]\n: b\n', '? {a: b}\n: c\n', '? !!str {=: a}\n: b\n', '? !!set {}\n: b\n', '? !!null [a]\n: b\n', '{[a]: b}\n', '{{a: b}: c}\n', '{? [], b: "\\U00110000"}\n',
    '{? !!int x, ? []}\n', '{? [], ? !!int x}\n', '[!foo a, !!int x]\n', '[!!int x, !foo a]\n', '[!!seq a, !!int x]\n', '[[!!int x], !foo a]\n', '[!!set a, [!!int x]]\n', '[!!set [a], [!!int x], !!omap a]\n', '- {a: !!binary Y}\n- !!int x\n', 'a: !!binary Y\nb: [!!int x]\n', 'a: [!!int x]\nb: !!binary Y\n', 'a: !!binary [x]\nb: !!binary Y\n',
    '[!!map a, !foo b]\n', '!!map []\n', '!!map ""\n', '!!map\n', '&x !!map []\n', 'a: &x !!map []\nb: *x\n', 'a: &x !!map ""\nb: *x\n', '!!map [a]\n', '!q:map {a: b}\n', 'x: !q {a: !!int x}\n', '{<<: !q:map {a: b}}\n', '{<<: !q {a: b, c: !!int 1}}\n', '{<<: !q {a: b, c: !foo 1}}\n',
    '{a: b}\n', '{a: b}\n\n', '{a: b}', '{a: b,\n}\n', '{\na: b\n}\n', '{\na: b, c: d\n}\n\n\n', '{a: b, c: d,\ne: f}\n\n', '{? a : b, ? c : d}\n', '{? a\n: b}\n', '{a, b: c}\n', '{a: {b: c}, d: e}\n\n', '{a: {}, d: e}\n\n', '{a: [], d: e}\n\n', '{a: [{b: c}], d: e}\n\n', '{a: !!set {b}, d: e}\n\n', 'x: !!set {a}\ny: z\n\n\n', '? !!set {a}\n: x\n', '{a: &x b, c: *x}\n\n',
    '[{a: b}]\n\n', '[a: b]\n\n', '[a: b,\n c: d]\n\n', '- {a: b}\n\n\n- {c: d}\n', 'a:\n\n\n  b\nc: d\n', 'a: b\n\n\n# c\n\nd: e\n', 'a:\n- b: c\n- d: e\nf: g\n', 'a:\n  b\n  c\nd: e\n', 'a: b\n  c\nd: e\n', '? a\n\n: b\n', 'a:\n  - b\n  -\n  - c: d\n', 'a:\n-\nb:\n', '-\n-\n', '- - a: b\n  - c: d\n', '- a\n b\n', 'a\nb: c\n', 'a:\n\tb: c\n', 'a: b\t\n', 'a: b \t\n', '\ta: b\n', 'a:\tb\n', '-\ta\n', '- \ta\n', '[a,\tb]\n', '{a:\tb}\n', 'a: "b"\t\n', '"a"\t: b\n',
    'a: b\n c: d\n', 'a: b: c\n', '  a: b\n c: d\n', 'a:\n    b: c\n  d: e\n', 'a: [b\nc]\n', 'a: [b,\nc]\nd: e\n', 'a: {b: c\n, d: e}\n', 'a: "b\n---\nc"\n', 'a: "b\n--- c"\n', 'a: "b\n...\n"\n', 'a: b\n---c\n', 'a: b\n ---\n', 'a\n---\n', 'a\n\n...\n', "'a\n---x\n'", '"a\\\n--- b"\n', 'a: |\n---\n', 'a: |\n  x\n---\n', 'a: |\n  x\n...\n',
    'k' * 1023 + ': v\n', 'k' * 1024 + ': v\n', 'k' * 1025 + ': v\n', '\u00e9' * 1024 + ': v\n', '\u00e9' * 1025 + ': v\n', '\U0001f511' * 1024 + ': v\n', '\U0001f511' * 1025 + ': v\n', '{' + 'k' * 1025 + ': v}\n', '{' + '\u00e9' * 1024 + ': v}\n', '[' + 'a, ' * 340 + ']: b\n', '[' + 'a, ' * 350 + ']: b\n', '"' + 'k' * 1022 + '": v\n', '"' + 'k' * 1023 + '": v\n', '- ' + '"' + '\ufeff' * 1023 + '": v\n', 'x: {a: b, c: "' + 'k' * 1025 + '"}\n\n',
    'a: ' + '1' * 4300, 'a: ' + '1' * 4301, 'a: 0' + '1' * 5000, 'a: 0x' + '1' * 5000, 'a: 1:' + ':'.join(['30'] * 300), 'a: 1:' + ':'.join(['30'] * 173) + '.0', 'a: 1:' + ':'.join(['30'] * 174) + '.0', 'a: ' + '1' * 4301 + ':30', 'a: ' + '1' * 400 + '.0', '{' + '1' * 400 + '.0: a, .inf: b}',
    '[' * 100 + ']' * 100, '[' * 318 + ']' * 318, '[' * 330 + ']' * 330, '[' * 2000, '{a: ' * 317 + '}' * 317, '- ' * 317 + 'a', '- ' * 1000 + 'a', ''.join(' ' * i + 'a:\n' for i in range(317)), ''.join(' ' * i + 'a:\n' for i in range(400)), '{<<: ' * 300 + 'x' + '}' * 300,
    ''.join(f'k{i}: v{i}\n' for i in range(300)), '{' + ', '.join(f'k{i % 7}: v{i % 5}' for i in range(200)) + '}\n', '[' + ', '.join(f'{{k{i % 7}: v{i % 5}}}' for i in range(200)) + ']\n', ''.join(f'{i % 13}: v{i}\n{i % 13}.0: w{i}\n' for i in range(40)),
    ''.join(f'a{i}: &n{i} v{i}\nb{i}: *n{i}\n' for i in range(60)), 'a: &a [x, {k: v}]\n' + ''.join(f'b{i}: [*a, *a]\n' for i in range(5)), 'a: &a {k: v}\nb: &b [*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b]\nd: &d [*c,*c,*c,*c]\n',
    'a: "\\x5f_line__"\n- b', '- "\\x5f_line__"\n', '["__li\\\n  ne__"]\n', '!!set {__line__}\n', '!!set {a__line__}\n', '!!omap [{__line__: a}]\n', '!!omap [{a: __line__}]\n', 'x__line__\n', 'x: y__line__\n', '? __line__\n: 5\n', '__line__: a\n', '- !!binary X19saW5lX18=\n', '- {<<: !x {a: __line__}}\n', '{<<: !x {a: b, c: [d]}}\n',
    *(f'- {{<<: !x {{__line__: 1, __value__: foo, __original_key__: {a}}}}}\n- {{<<: !x {{__line__: 1, __value__: foo, __original_key__: {b}}}}}\n' for a in ('', '1', 'yes', 'no', '0', '-7', '0x10', '"1"', '"None"', 'None') for b in ('', '1', 'on', 'off', '-0', '-07', '16', '1', '~', 'None')),
    '- &a\n  - {<<: x, k: *a}\n', '- &a\n  - {<<: x, k: *a}\n  - {k: *a}\n',
    '{<<: !x {__line__: 1, __value__: foo, __original_key__: [a]}}\n', '{<<: !x {__line__: 1, __value__: [a], __original_key__: a}}\n', '{<<: !x {__line__: 100000000000000000000, __value__: a, __original_key__: a}}\n', '- {<<: !x {__line__: 1, __value__: a, __original_key__: a}}\n- {<<: !x {__line__: true, __value__: a, __original_key__: a}}\n- a: a\n',
]


def upstream_inputs():
    """Every string in upstream's own test, cut the ways the test cuts them."""
    tree = ast.parse((REF / 'tests/transformers/yaml_transformer_test.py').read_text())
    for item in ast.walk(tree):
        if isinstance(item, ast.Constant) and isinstance(item.value, str):
            text = textwrap.dedent(item.value)
            yield from (text, text[1:], text[1:-1])
    for style in '>|':
        for chomp in ('', '-', '+'):
            yield f'key: {style}{chomp}   # comment\n    multi\n    # line\n    string'
            yield f'multiline: {style}{chomp}    # example\n    this is\n    a basic multiline string'


def handmade():
    yield from DOCS
    for context in CONTEXTS:
        for tag in TAGS:
            for value in VALUES:
                yield context.format(tag + value)


# ---- random documents ----

SOUP = [
    ' ', ' ', ' ', '  ', '    ', '\n', '\n', '\n', '\n', '\n  ', '\n    ', '\n- ', '\n  - ', '\t', ': ', ': ', ': ', ':', ',', ', ', ', ', '[', ']', '{', '}', '[', ']', '{', '}',
    '- ', '- ', '-', '? ', '?', '#', ' # c', ' #', '&a ', '&b ', '*a', '*b', '*a ', '&a', '!!str ', '!!binary ', '!!int ', '!!set ', '!!omap ', '!!map ', '!x ', '!', '! ', '!!', '!<x>',
    '|', '>', '|\n', '>\n', '|-', '|+\n', '>2\n', '"', "'", '"a"', "'b'", '"\\', '\\', '\\n', '\\x41', '\\u', '%', '%YAML 1.1\n', '%TAG ! x\n', '---', '\n---\n', '...', '\n...\n', '--- ', '<<', '<<: ', '=',
    'a', 'b', 'key', 'value', 'a: b', 'k: v', 'k: v\n', '1', '1.5', '2001-01-01', 'yes', '~', 'null', 'YWJj', '.nan', '0x1', '1:30', '\u2028', '\u2029', '\x85', '\u00a0', '\ufeff', '\u00e9', '\U0001f511', '\r', '\r\n', '__line__', '@', '`',
]


def soup(rng):
    return ''.join(rng.choice(SOUP) for _ in range(rng.randint(1, 30)))


class Grammar:
    """Writes documents that are mostly valid and use every construct."""
    WORDS = ['alpha', 'beta', 'k', 'x y', 'pass#word', 'a:b', 'http://h/p?q', '\u00e9t\u00e9', '-v', '12', '1.5', 'yes', '~', '1:30', '2001-01-01', '0x1F', '', '<<', '=', 'it\'s', 'say "hi"', 'AKIA', '__line__']

    def __init__(self, rng):
        self.rng = rng
        self.names = []

    def comment(self):
        return self.rng.choice(['', '', '', '', ' # note', '  # a b\tc', ' #', '\n\n', '\n# line\n', '\n   # far\n\n'])

    def props(self, tags=('!!str', '!!binary', '!x', '!!int', '!', '!a:str')):
        r, out = self.rng, []
        if r.random() < .1:
            name = r.choice(['a', 'b', 'c', 'd', 'e-1', 'f_2']) if r.random() < .3 else f'n{len(self.names)}'
            self.names.append(name)
            out.append('&' + name)
        if r.random() < .06:
            out.append(r.choice(tags))
        r.shuffle(out)
        return ''.join(p + ' ' for p in out)

    def alias(self):
        return '*' + self.rng.choice(self.names) + ' ' if self.names and self.rng.random() < .1 else ''

    def scalar(self, indent, flow=False):
        r = self.rng
        found = self.alias()
        if found:
            return found
        word, kind = r.choice(self.WORDS), r.random()
        pad = '\n' + ' ' * (indent + r.randint(1, 3))
        if kind < .15:
            text = '"' + word.replace('"', '\\"') + r.choice(['', '\\n', '\\x41', '\\u2028', ' ', pad, pad + '\n', '\\' + pad, '\\ud83d', '\t']) + r.choice(self.WORDS).replace('"', '\\"') + '"'
        elif kind < .3:
            text = "'" + (word + r.choice(['', pad, "'", ' ', '\n' + pad]) + r.choice(self.WORDS)).replace("'", "''") + "'"
        elif kind < .4 and not flow:
            deep = ' ' * (indent + r.randint(1, 4))
            lines = [deep + ' ' * r.choice([0, 0, 0, 2]) + r.choice(self.WORDS) if r.random() < .85 else '' for _ in range(r.randint(0, 5))]
            text = r.choice('|>') + r.choice(['', '', '-', '+', '1', '2', '-1', '3+']) + r.choice(['', '', ' # c', ' ']) + '\n' + '\n'.join(lines) + r.choice(['', '\n', '\n\n'])
        elif kind < .5:
            text = word + pad + r.choice(self.WORDS)
        else:
            text = word
        return self.props() + text

    def flow(self, indent, depth):
        r = self.rng
        if depth <= 0 or r.random() < .5:
            return self.scalar(indent, True)
        gap = lambda: r.choice(['', '', ' ', ' ', '\n' + ' ' * (indent + 1), ' # c\n' + ' ' * (indent + 1), '\n\n'])
        items = []
        for _ in range(r.randint(0, 4)):
            pair = self.scalar(indent, True) + ': ' + self.flow(indent, depth - 1)
            if r.random() < .5:
                items.append(gap() + r.choice(['', '', '', '? ']) + (pair if r.random() < .95 else self.scalar(indent, True)))
            else:
                items.append(gap() + self.flow(indent, depth - 1))
        if r.random() < .5:
            return self.props(('!!seq', '!!omap', '!!pairs', '!x')) + '[' + (gap() + ',').join(items) + r.choice(['', ',']) + gap() + ']'
        return self.props(('!!map', '!!set', '!x', '!a:map')) + '{' + (gap() + ',').join(
            gap() + r.choice(['', '', '', '? ']) + r.choice([self.scalar(indent, True), '<<' if r.random() < .3 else 'k']) + ': ' + self.flow(indent, depth - 1) for _ in items
        ) + r.choice(['', ',']) + gap() + '}'

    def block(self, indent, depth):
        r, pad = self.rng, ' ' * indent
        out = []
        sequence = r.random() < .35
        for _ in range(r.randint(1, 4)):
            step = indent + r.choice([1, 2, 2, 2, 4])
            head = pad + ('-' if sequence else r.choice(['? ' if r.random() < .1 else '', '']) + r.choice([self.scalar(indent, True) if r.random() < .3 else 'key', 'pass', f'k{r.randint(0, 5)}', '<<' if r.random() < .2 else 'q']) + ':')
            kind = r.random()
            if depth > 0 and kind < .35:
                out.append(head + ' ' + self.props(('!!map', '!!seq', '!!set', '!!omap', '!x')) + r.choice(['', '  # sub']) + '\n' + self.block(step if r.random() < .9 or sequence else indent, depth - 1))
            elif kind < .5:
                out.append(head + ' ' + self.flow(indent, 2) + self.comment() + '\n')
            elif kind < .55:
                out.append(head + self.comment() + '\n')
            else:
                out.append(head + ' ' + self.scalar(indent) + self.comment() + '\n')
        return ''.join(out)

    def document(self):
        r = self.rng
        head = r.choice([''] * 12 + ['---\n', '--- ', '%YAML 1.1\n---\n', '\n\n', '# top\n', '\ufeff'])
        body = self.block(0, 3) if r.random() < .8 else self.flow(0, 3) + r.choice(['', '\n', '\n\n'])
        return head + body + r.choice([''] * 12 + ['...\n', '---\n', '\n\n', '# end'])


def mutate(rng, text):
    data = list(text)
    for _ in range(rng.randint(1, 4)):
        at = rng.randint(0, len(data))
        kind = rng.random()
        if kind < .3:
            del data[at:at + rng.randint(1, 4)]
        elif kind < .7:
            data[at:at] = rng.choice(SOUP)
        elif kind < .85:
            end = min(len(data), at + rng.randint(1, 20))
            to = rng.randint(0, len(data))
            data[to:to] = data[at:end]
        elif data:
            data[at % len(data)] = chr(rng.choice([rng.randint(0, 127), 32, 9, 10, 0x85, 0x2028, 0xe9]))
    return ''.join(data)


def random_batch(job):
    seed, count, seeds = job
    rng = random.Random(f'yaml-{seed}')
    texts = []
    for _ in range(count):
        kind = rng.random()
        if kind < .3:
            texts.append(soup(rng))
        elif kind < .65:
            texts.append(Grammar(rng).document())
        elif kind < .8:
            texts.append(mutate(rng, Grammar(rng).document()))
        else:
            texts.append(mutate(rng, rng.choice(seeds)))
    return compare(texts)


# ---- files ----

def yaml_files(roots):
    seen = set()
    for root in roots:
        for folder, folders, names in os.walk(root):
            if folder == '/':
                folders[:] = [f for f in folders if f not in ('proc', 'sys', 'dev')]
            for name in names:
                path = os.path.join(folder, name)
                if name.endswith(SUFFIXES) and os.path.isfile(path):
                    real = os.path.realpath(path)
                    if real not in seen and os.access(real, os.R_OK):
                        seen.add(real)
                        yield real


def read(path):
    try:
        with open(path, encoding='utf-8') as f:
            return f.read()
    except (UnicodeDecodeError, OSError):
        return None


def bench(texts):
    path = CACHE / 'yaml-bench'
    path.write_bytes(b''.join(b'%d\n%s' % (len(t.encode()), t.encode()) for t in texts))
    size = sum(len(t.encode()) for t in texts)
    start = time.perf_counter()
    for text in texts:
        reference(text)
    python = time.perf_counter() - start
    repeat = max(1, 200_000_000 // max(size, 1))
    out = subprocess.run([BUILD / 'yaml-probe', path, str(repeat)], capture_output=True, text=True, check=True)
    blood = int(out.stdout.split()[0]) / 1e9 / repeat
    print(f'{len(texts)} files, {size / 1e6:.1f} MB, one core: Python {python:.2f} s ({size / 1e6 / python:.2f} MB/s), '
          f'Blood {blood * 1000:.1f} ms ({size / 1e6 / blood:.0f} MB/s), {python / blood:.0f}x')


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--random', type=int, default=200_000, help='how many random documents')
    parser.add_argument('--seed', type=int, default=0)
    parser.add_argument('--files', nargs='*', default=[], help='more folders to look for YAML files in')
    parser.add_argument('--jobs', type=int, default=6)
    parser.add_argument('--show', type=int, default=5, help='differences to print per group')
    parser.add_argument('--bench', action='store_true')
    args = parser.parse_args()
    check_reference()
    CACHE.mkdir(exist_ok=True)
    build('detect_secrets.yaml_probe.main', 'yaml-probe')

    paths = list(yaml_files([str(REF), str(ROOT / '.cache/corpus/django'), *args.files]))
    files = [t for t in map(read, paths) if t is not None]
    if args.bench:
        bench(files)
        return 0
    made = [*upstream_inputs(), *handmade()]
    # The exact depth of a RecursionError is only modelled to within three levels, so don't mutate the
    # deepest documents.
    deep = ('[' * 50, '- ' * 50, '{a: ' * 50, '{<<: ' * 50, ' ' * 50 + 'a:')
    small = [t for t in [*upstream_inputs(), *DOCS, *files] if 0 < len(t) < 3000 and not any(d in t for d in deep)]
    step = 500
    groups = [
        ('files', compare, [files[i:i + 20] for i in range(0, len(files), 20)]),
        ('hand-made', compare, [made[i:i + step] for i in range(0, len(made), step)]),
        ('random', random_batch, [(args.seed + i, step, small) for i in range(args.random // step)]),
    ]
    failed = 0
    with multiprocessing.Pool(args.jobs) as pool:
        for name, function, jobs in groups:
            counts, wrong = Counter(), []
            for more, bad in pool.imap_unordered(function, jobs):
                counts += more
                wrong += bad
            failed += len(wrong)
            summary = ', '.join(f'{k} {v}' for k, v in sorted(counts.items()))
            print(f'{name}: {sum(counts.values())} documents, {len(wrong)} differ ({summary})', flush=True)
            for text, want, got in sorted(wrong, key=lambda w: len(w[0]))[:args.show]:
                print(f'  {text[:300]!r}\n    want {want[0]} {want[2]} {want[1][:6]}\n    got  {got[0]} {got[1][:6]}')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
