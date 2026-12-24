#!/usr/bin/env python3
"""Check the engine's control flow against `core/scan.py` and `core/secrets_collection.py`.

Run with the reference interpreter: .venv-extras/bin/python tools/engine_flow_gate.py [--rounds N]
The real scanning code of the reference runs with small stand-ins for its plugins, filters and
transformers. The engine runs with the same stand-ins written in Blood (`tools/engine_fakes`). So
this checks which lines are searched, in what order, with what context and under which names, and
nothing about the real detectors.
"""
import argparse
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

from refenv import BLOOD
from refenv import CACHE
from refenv import check_reference
from refenv import LINKER
from refenv import ROOT

ALLOWLIST = 'detect_secrets.filters.allowlist.is_line_allowlisted'


def build_with_fakes() -> Path:
    """The probe, with the engine, model and state from `src` and everything else faked."""
    top = CACHE / 'engine-fakes'
    shutil.rmtree(top / 'src', ignore_errors=True)
    (top / 'src').mkdir(parents=True)
    for name in ('package.blood', 'package.lock'):
        shutil.copy(ROOT / name, top)
    for part in ('engine', 'model', 'state'):
        shutil.copytree(ROOT / 'src' / part, top / 'src' / part)
    for name in ('engine_probe.blood', 'maclog.blood', 'version.blood'):
        shutil.copy(ROOT / 'src' / name, top / 'src')
    shutil.copy(ROOT / 'tools/engine_fakes/fakes.blood', top / 'src')
    target = ['--target', os.environ['DS_TARGET']] if os.environ.get('DS_TARGET') else []
    subprocess.run(
        [str(BLOOD), 'build', *target, 'detect_secrets.engine_probe.main', '-o', str(top / 'probe')],
        cwd=top, env={'BLOOD_CC': LINKER, **os.environ}, check=True, stdout=subprocess.DEVNULL,
    )
    return top / 'probe'


def install_fakes():
    """The Python half of `tools/engine_fakes/fakes.blood`."""
    from detect_secrets import settings, transformers
    from detect_secrets.core import scan
    from detect_secrets.plugins.base import RegexBasedDetector
    from detect_secrets.transformers.exceptions import ParsingError
    from detect_secrets.util.filetype import determine_file_type, FileType

    class First(RegexBasedDetector):
        secret_type = 'First Kind'
        denylist = [re.compile(r'S[0-9]+')]

    class Second(RegexBasedDetector):
        secret_type = 'Second Kind'
        denylist = [re.compile(r'K[0-9\ud800-\udfff]+')]

        def analyze_line(self, filename, line, line_number=0, context=None, **kwargs):
            if determine_file_type(filename) == FileType.GO:
                return set()
            for word in ('BOOM', 'SLOWLY'):
                if word in line:
                    raise RecursionError(word)
            return super().analyze_line(filename, line, line_number, context, **kwargs)

    def is_line_allowlisted(filename, line, context):
        previous = context.previous_line
        # `check_newline` shows that the real patterns can't see this newline either.
        previous = previous[:-1] if previous.endswith('\n') else previous
        return 'ALLOW' in line or previous.endswith('NEXT')

    def skip_line(line):
        return 'SKIPLINE' in line

    def skip_secret(secret):
        return secret.endswith('9')

    def only_first(secret, line, plugin):
        return type(plugin) is Second and 'ONLYFIRST' in line

    def too_slow(secret):
        # The engine gives up on this one. The original has no such limit.
        if secret == 'S55':
            raise RecursionError('STEPS')

    def exclude_file(filename):
        raise re.error('broken file pattern')

    def exclude_line(line):
        raise re.error('broken line pattern')

    def exclude_secret(secret):
        raise re.error('broken secret pattern')

    def skip_file(filename):
        return 'skipfile' in filename

    def is_invalid_file(filename):
        # The first filter for every file, so this knows which file a failure belongs to.
        state.current = filename
        return not os.path.isfile(filename)

    def wrap(text, how):
        if 'NONE' in text:
            return []
        lines = [f'{how} {part}' for part in text.split('\n')]
        return lines + [f'S777{how}\nK777\n\u3000'] if 'MORE' in text else lines

    def transformer(how, is_eager, accepts, words):
        def parse_file(file):
            text = file.read()
            if how == 'yaml':
                for word in ('RAISE', 'ENDLESS', 'CANNOT'):
                    if word in text:
                        raise ValueError(word)
                text = text.replace('LONE', '\ud83d')
            if not any(word in text for word in words):
                raise ParsingError
            return wrap(text, how)
        return SimpleNamespace(is_eager=is_eager, should_parse_file=accepts, parse_file=parse_file)

    fakes = [
        transformer('ini', False, lambda name: True, ['INI']),
        transformer('eager', True, lambda name: determine_file_type(name) == FileType.OTHER, ['INI', 'HEAD']),
        transformer('yaml', False, lambda name: determine_file_type(name) == FileType.YAML, ['YAML']),
    ]
    transformers.get_transformers = lambda: fakes
    plugins = [First(), Second()]
    state = SimpleNamespace(allowlist=True, invalid=True, broken=(), current='')

    def get_filters():
        out = [is_invalid_file] if state.invalid else []
        out += [skip_file, skip_line, skip_secret, only_first]
        patterns = {'file': exclude_file, 'line': exclude_line, 'secret': exclude_secret}
        line_filters = [is_line_allowlisted] if state.allowlist else []
        # Only the order within a pass matters. A line's secrets come in random order, so a broken
        # pattern for them must fail before `too_slow`, which fails on some.
        out += line_filters + [patterns[name] for name in state.broken] + [too_slow]
        for function in out:
            code = function.__code__
            function.injectable_variables = set(code.co_varnames[:code.co_argcount])
            function.path = function.__name__
        return out

    get_filters.cache_clear = lambda: None
    fake_settings = SimpleNamespace(
        filters={}, json=lambda: {},
        disable_filters=lambda *names: [
            setattr(state, 'allowlist', state.allowlist and name != ALLOWLIST) or
            setattr(state, 'invalid', state.invalid and not name.endswith('is_invalid_file')) for name in names
        ],
    )
    scan.get_filters, scan.get_plugins = get_filters, lambda: plugins
    scan.get_settings = settings.get_settings = lambda: fake_settings
    scan.is_line_allowlisted = is_line_allowlisted
    from detect_secrets.plugins import base
    base.get_settings = scan.get_settings
    return state


def reference(state, mode: str, root: str, files):
    """Rows as the probe prints them. The pool is replaced by a loop, with the pool's own rules."""
    from detect_secrets.core import scan, secrets_collection
    mode, *state.broken = mode.split('+')
    state.allowlist, state.invalid, state.current = True, mode != 'custom', None
    if mode == 'string':
        return [('', s) for s in scan.scan_line(files[0])]
    if mode == 'hook':
        from detect_secrets.core.secrets_collection import SecretsCollection
        found = SecretsCollection()
        for name in files:
            found.scan_file(name)
        return list(found)
    if mode == 'allowlisted':
        rows = []
        for name in files:
            rows += [(s.filename, s) for s in scan.scan_for_allowlisted_secrets_in_file(name)]
        return rows

    class Pool:
        def __init__(self, **kwargs):
            # A child rebuilds its settings, and that brings the default filters back.
            state.invalid = True

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def imap_unordered(self, function, items):
            return map(function, items)

    secrets_collection.mp.Pool = Pool
    secrets_collection.get_settings = scan.get_settings
    found = secrets_collection.SecretsCollection(root=root)
    found.scan_files(*files, num_processors=2)
    return list(found)


def rows_of(data: bytes):
    fields, at = [], 0
    while at < len(data):
        size, = struct.unpack_from('<I', data, at)
        fields.append(data[at + 4:at + 4 + size].decode())
        at += 4 + size
    return fields


WORDS = [
    'S1', 'K2', 'S9', 'K19', 'S123', 'K123', 'S1', 'word', 'ALLOW', 'NEXT', 'NEXT', 'SKIPLINE', 'ONLYFIRST', '\n', '\n', '\n',
    '\n', '\r\n', '\r', ' ', '\u3000', '\x1f\n', 'NEXT\n', 'NEXT \n', 'NEXT\r\n', '\u00e9',
]
SWITCHES = ['', '', '', 'INI', 'YAML', 'HEAD', 'INI NONE', 'YAML NONE', 'HEAD NONE', 'INI MORE', 'YAML MORE', 'HEAD MORE',
            'INI YAML', 'HEAD YAML', 'YAML K1LONE', 'YAML K1LONE SKIPLINE', 'YAML LONE K2', 'YAML LONE9 K19',
            'BOOM SKIPLINE', '\nNEXT\nBOOM\n', '\nALLOW SLOWLY\n', '\nBOOM SKIPLINE\nS1 K1\n', '\nSKIPLINE S55 ', '\nS55 ALLOW\n']
FAILURES = ['RAISE', 'ENDLESS', 'CANNOT', 'YAML K9LONE', 'INI RAISE', 'BOOM', 'SLOWLY', '\nBOOM SKIPLINE\nSLOWLY', 'YAML BOOM', 'ALLOW BOOM',
            'ALLOW SLOWLY', 'S55 ', 'S55 BOOM', 'SKIPLINE S55\nK1LONE BOOM']
NAMES = ['a.py', 'b.yaml', 'c.txt', 'd', 'e.go', 'skipfile.py', 'sub/f.txt', 'back\\slash.txt', 'sub/g.yaml', 'link.txt']


ODD = ['./b.yaml', './/d', '.\\a.py', 'sub\\f.txt', 'sub\\..\\d', 'sub/../back\\slash.txt', './sub/./g.yaml', '../top/c.txt']


# What an exception's text turns into: the kind of failure, and part of the message.
REASONS = {
    'utf-8': ('crash', 'UnicodeEncodeError: '), 'not enough': ('crash', 'ValueError: not enough'),
    'RAISE': ('crash', 'Exception: '), 'ENDLESS': ('unsupported', 'never finishes'), 'CANNOT': ('unsupported', 'original_key'),
    'BOOM': ('crash', 'RecursionError: BOOM'), 'SLOWLY': ('unsupported', 'keyword_exclude'),
    'STEPS': ('unsupported', 'too many steps on this text'), 'broken file': ('crash', 're.error: broken file'),
    'broken line': ('crash', 're.error: broken line'), 'broken secret': ('crash', 're.error: broken secret'),
}


def random_file(rng: random.Random) -> bytes:
    if rng.random() < 0.08:
        return rng.choice([b'', b'\n', b' ', b'S1\xff', b'\r'])
    words = rng.choices(WORDS, k=rng.choice([1, 4, 12, 40]))
    if rng.random() < 0.7:
        words.insert(rng.randrange(len(words) + 1), rng.choice(FAILURES if rng.random() < 0.05 else SWITCHES))
    if rng.random() < 0.5:
        words = [w for w in words if not re.match('[SK][0-9]', w)] + ['HEAD', 'S5'][:rng.randrange(3)]
    return rng.choice(['', ' ']).join(words).encode()


def check_flow(probe: Path, rounds: int, rng: random.Random) -> bool:
    state, counts, bad = install_fakes(), Counter(), 0
    home = os.getcwd()
    for _ in range(rounds):
        base = Path(tempfile.mkdtemp(prefix='engine-flow-')).resolve()
        (base / 'top/sub').mkdir(parents=True)
        for name in NAMES[:-1]:
            (base / 'top' / name).write_bytes(random_file(rng))
        (base / 'top/link.txt').symlink_to('c.txt')
        (base / 'to\\p').symlink_to('top')
        os.mkfifo(base / 'top/pipe.txt')
        # What a backslash turns into, sometimes.
        if rng.random() < 0.5:
            (base / 'top/back').mkdir()
            (base / 'top/back/slash.txt').write_bytes(random_file(rng))
        for _ in range(12):
            mode = rng.choice(['files', 'files', 'custom', 'hook', 'allowlisted', 'string'])
            cwd, root = rng.choice([('top', ''), ('top', '.'), ('.', 'top'), ('.', './top/'), ('top/sub', '..'),
                                    ('.', str(base / 'top')), ('.', 'to\\p'), ('top/sub', '../../top/sub/..')])
            files = rng.sample([*NAMES, 'nope', 'sub', './a.py', 'sub/../c.txt', *ODD], rng.choice([1, 1, 2, 5]))
            if rng.random() < 0.25:
                # Enough for several workers.
                files = rng.choices(files + NAMES[:-1], k=rng.randrange(40, 90))
                counts['long lists'] += 1
            if mode in ('allowlisted', 'hook') or not root:
                cwd, root = 'top', ''
            if mode == 'string':
                files = [random_file(rng).decode(errors='ignore').replace('\n', ' ').replace('\r', ' ')]
            if mode != 'custom' or len(files) > 1:
                # Nobody writes to it, so opening it the wrong way hangs. The original hangs with `-C`.
                files += ['pipe.txt'] if mode != 'string' and rng.random() < 0.2 else []
            full = mode
            if rng.random() < 0.3:
                full = '+'.join([mode, *sorted(rng.sample(['file', 'line', 'secret'], rng.choice([1, 1, 2])))])
            os.chdir(base / cwd)
            try:
                want = reference(state, full, root, files)
            except (ValueError, RecursionError, re.error) as error:
                want = str(error)
            answers = set()
            for cores in ('1', '3', '8'):
                run = subprocess.run([probe, 'scan', full, cores, root, *files], capture_output=True, timeout=20)
                counts[mode] += 1
                answers.add((run.returncode, run.stdout, run.stderr))
                if isinstance(want, str):
                    counts['crashes'] += 1
                    counts[next(key for key in REASONS if key in want)] += 1
                    got = run.stderr
                    kind, reason = next(value for key, value in REASONS.items() if key in want)
                    # In string mode, and with `-C` and one file, no filter told the name.
                    name = os.fsencode(state.current) if state.current else b''
                    same = run.returncode == 1 and not run.stdout and got.count(b'\n') == 1
                    same = same and got.startswith(f'{kind}: '.encode() + name) and reason.encode() in got
                else:
                    got = rows_of(run.stdout)
                    if mode == 'allowlisted':
                        same = got.pop(0) == str(int(not state.allowlist))
                    else:
                        same = True
                    rows = [tuple(got[i:i + 6]) for i in range(0, len(got), 6)]
                    expected = [
                        (name, s.filename, s.type, str(s.line_number), s.secret_hash, s.secret_value) for name, s in want
                    ]
                    if mode in ('string', 'allowlisted'):
                        # The probe prints these as found. A plugin's answer is a set, so its order is random.
                        rows, expected = sorted(set(rows)), sorted(set(expected))
                    counts['secrets'] += len(expected)
                    counts['filed under another name'] += sum(row[0] != row[1] for row in expected)
                    # Equal secrets with different names of their own tie in Python's sort, and then a
                    # set's random order decides. Everything the sort looks at must match in order.
                    keys = [[(r[0], r[2], r[3], r[4]) for r in part] for part in (rows, expected)]
                    same = same and keys[0] == keys[1] and sorted(rows) == sorted(expected) and run.returncode == 0
                if not same or len(answers) > 1:
                    bad += 1
                    if bad <= 3:
                        print(f'FAIL {base} cwd={cwd} root={root!r} {full} {files} cores={cores}')
                        print('   status', run.returncode, run.stderr[:200])
                        if isinstance(want, str):
                            print('   want', want, 'got', got)
                        else:
                            print('   missing', sorted(set(expected) - set(rows))[:4])
                            print('   extra  ', sorted(set(rows) - set(expected))[:4])
        os.chdir(home)
        if not bad:
            shutil.rmtree(base)
    print(f'flow: {bad} wrong; ' + ', '.join(f'{n} {k}' for k, n in counts.items()))
    return not bad


def check_newline(count: int, rng: random.Random) -> bool:
    """The engine leaves the final newline off `previous_line`. Can a pattern tell?"""
    from detect_secrets.filters.allowlist import _get_allowlist_regexes_for_file
    _, nextline = _get_allowlist_regexes_for_file('x')
    words = ['#', '//', '/*', '*/', "'", '--', '<!--', '-->', ' ', '\t', '\r', '\x0b', '\u3000', 'pragma:', 'pragma: ',
             'allowlist nextline secret', 'allowlist-nextline-secret', 'x', '\n']
    wrong = hits = 0
    for _ in range(count):
        line = ''.join(rng.choices(words[:8], k=1) + rng.choices(words[8:10], k=rng.randrange(2)))
        line += 'pragma: allowlist nextline secret' if rng.random() < 0.7 else ''.join(rng.choices(words, k=4))
        line += ''.join(rng.choices(words, k=rng.randrange(4)))
        line = line.rstrip('\n')
        for regex in nextline:
            with_newline = bool(regex.search(line + '\n'))
            hits += with_newline
            wrong += with_newline != bool(regex.search(line))
    print(f'newline: {wrong} wrong of {count} lines, {hits} matches')
    return not wrong


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rounds', type=int, default=100)
    parser.add_argument('--seed', type=int, default=1)
    args = parser.parse_args()
    check_reference()
    probe = build_with_fakes()
    rng = random.Random(args.seed)
    ok = check_newline(50_000, rng)
    return 0 if check_flow(probe, args.rounds, rng) and ok else 1


if __name__ == '__main__':
    sys.exit(main())
