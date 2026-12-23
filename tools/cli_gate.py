#!/usr/bin/env python3
"""Compare the port's command line parser with the original's, without scanning anything.

    tools/cli_gate.py [--cases N] [--seed S] [--show N]

Generates N command lines, split over both programs and both profiles, and N/2 texts for the
Python text functions the port reimplements. Python's parser runs in-process; the port runs
through `detect_secrets.cli_probe`. Compared for each command line: exit status, stdout, stderr,
and, when parsing succeeds, the options and the settings they lead to. A Python traceback matches
any message with status 1. Command lines the port answers with NOT_PORTED are counted by reason.
"""
import argparse
import collections
import json
import os
import random
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from refenv import build  # noqa: E402
from refenv import ROOT  # noqa: E402

NOT_PORTED = 70
PROFILES = ('plain', 'extras')
CRASH = '<python traceback>'

FILES = ['ok.py', 'words.txt', 'model.json', 'b.json', 'empty.json', 'broken.json', 'incomplete.json',
         'latin1.txt', 'plugin.txt', 'dir/inner.py', 'link.py']
BASELINES = ['b.json', 'old.json', 'older.json', 'newer.json', 'words.json', 'shortwords.json', 'lostwords.json',
             'gibberish.json', 'ownmodel.json', 'noversion.json', 'badversion.json', 'list.json', 'nofilters.json',
             'latin1.txt', 'empty.json', 'broken.json', 'incomplete.json', 'nope', 'dir', '']
PATHS = FILES + ['dir', 'nope', 'dangling', '', '.', './ok.py', 'dir/../ok.py', "it's", 'ok.py/']
NUMBERS = ['0', '1', '4', '3.5', '8', '8.0', '8.01', '9', '-1', '-0.5', '-.5', '-5.', '.5', '5.', '1e0', '1E-3',
           '1e400', '-1e400', 'nan', '-nan', 'inf', '-inf', 'Infinity', 'abc', '', ' 4 ', '1_0', '_1', '1_',
           '1__0', '+3', '0x10', '1e', '1e+', '٣', '-٣', '\u00a04', '\x1c4', '007', '1 2', '4\n', '--4', '1.2.3',
           '9' * 30, '²']
NAMES = ['AWSKeyDetector', 'KeywordDetector', 'Base64HighEntropyString', 'HexHighEntropyString', 'Nope',
         'awskeydetector', '', 'é', 'Bad\nName']
FILTER_PATHS = [
    'detect_secrets.filters.heuristic.is_sequential_string', 'detect_secrets.filters.common.is_invalid_file',
    'detect_secrets.filters.allowlist.is_line_allowlisted', 'nodots', 'a.b', 'ok.py::f', 'dir/inner.py::f',
    'file://ok.py::f', 'file://dir/inner.py::f', 'file://dir/inner.py', 'file:///nope.py::f', './ok.py::f',
    './words.txt::f', './ok.py::f::g', 'http://x/y', 'http:', 'C:x::y', 'a+b:c', 'FILE://dir/inner.py::f',
    'file:x::y', '//[::1', '//a]b', '//ok℀.py/x', '//é/x', 'file://é/x::y', ' ./ok.py::f', './o\tk.py::f',
    './ok.py?::f', './ok.py#::f', '', '.', '1a:b', ':x::y',
]
TEXTS = ['x', 'AKIA', 'a b', '-dash', '--', '-', '', "it's", '"q"', "both'\"", '^a.*$', '(', 'é', '\u200b', '😀',
         '\U000e0001', 'line\nbreak', '\x7f', '\\', '=', 'a=b', '\u0378', '\xad']
SHARED = ['-n', '--no-verify', '--only-verified', '--list-all-plugins']
OPTIONS = {
    'main': ['-h', '--help', '-v', '--verbose', '--version'],
    'scan': ['-h', '--help', '--only-allowlisted', '--all-files', '--force-use-all-plugins', '--slim'] + SHARED,
    'audit': ['-h', '--help', '--diff', '--stats', '--report', '--only-real', '--only-false', '--json'],
    'hook': ['-h', '--help', '-v', '--verbose', '--version', '--json'] + SHARED,
}
ROOTS = [('-C', PATHS), ('-c', NUMBERS), ('--cores', NUMBERS)]
VALUED = [
    ('--baseline', BASELINES), ('--baseline', BASELINES), ('-p', PATHS), ('--plugin', PATHS), ('--base64-limit', NUMBERS),
    ('--hex-limit', NUMBERS), ('--disable-plugin', NAMES), ('--exclude-lines', TEXTS),
    ('--exclude-files', TEXTS), ('--exclude-secrets', TEXTS), ('--word-list', PATHS),
    ('--gibberish-model', PATHS), ('--gibberish-limit', NUMBERS), ('-f', FILTER_PATHS),
    ('--filter', FILTER_PATHS), ('--disable-filter', FILTER_PATHS),
]
VALUES = {
    'main': ROOTS, 'scan': [('--string', TEXTS)] + VALUED, 'audit': [], 'hook': ROOTS + VALUED,
}
COLUMNS = ['80', '80', '80', 'unset', '', 'abc', '0', '-5', ' 100 ', '1_00', '٩٠', '1', '2', '13', '22', '25',
           '28', '29', '30', '37', '40', '60', '79', '81', '120', '250', '10000', '9' * 40]


def words(rng: random.Random, parser: str, count: int) -> list:
    """Random arguments that mostly make sense to `parser`."""
    out = []
    for _ in range(count):
        roll = rng.random()
        if roll < 0.4 or not VALUES[parser] and roll < 0.7:
            # Asking for help ends everything, so ask less often.
            flags = OPTIONS[parser]
            flag = rng.choice(flags if rng.random() < 0.15 else [
                f for f in flags if f not in ('-h', '--help', '--version')])
            out += [mangle(rng, flag)]
        elif roll < 0.8 and VALUES[parser]:
            flag, values = rng.choice(VALUES[parser])
            value = rng.choice(values if rng.random() < 0.4 else values[:9])
            style = rng.random()
            if style < 0.65:
                out += [mangle(rng, flag), value]
            elif style < 0.85:
                out += [f'{mangle(rng, flag)}={value}']
            elif style < 0.95:
                out += [flag + value]
            else:
                out += [mangle(rng, flag)]
        elif roll < 0.92:
            out.append(rng.choice(PATHS))
        else:
            out.append(rng.choice(TEXTS + ['--bogus', '-x', '-nv', '-vv', '-vn', '-nx', '-nf', '-vC', '-vc4', '-n=',
                                           '-v=1', '-né', '-é', '--=x', '--v', '--e', '---', '-1', '-1x', '- x',
                                           '--no such', '-nC', '-vh', '-hv', '--ver=1', '-n-', '-vv=']))
    return out


def mangle(rng: random.Random, flag: str) -> str:
    roll = rng.random()
    if flag.startswith('--') and roll < 0.3:
        return flag[:rng.randrange(3, len(flag) + 1)]
    if roll < 0.02:
        return flag + rng.choice(['x', '=', '-', ' '])
    return flag


def command_line(rng: random.Random, program: str) -> list:
    if program == 'hook':
        return words(rng, 'hook', rng.randrange(0, 7))
    args = words(rng, 'main', rng.choice([0, 0, 0, 1, 1, 2]))
    if rng.random() < 0.96:
        command = rng.choice(['scan', 'scan', 'scan', 'audit'])
        args += [command, *words(rng, command, rng.randrange(0, 6))]
        if command == 'audit' and rng.random() < 0.6:
            args.append(rng.choice(PATHS))
    elif rng.random() < 0.7:
        args += [rng.choice(TEXTS + ['Scan', 'sca'])]
    return args


def random_text(rng: random.Random) -> str:
    alphabet = rng.choice([
        'ab-', 'abc  --', 'aB1-_ .,\t\n', "word-é٣ '\"!?&", '\u00a0\u2003 x-', 'a\x0b\x0c\r\n\x1c\x85\u2028b',
        '0123456789_. +-eE', 'infatyINFTY+- ', '٠١٢٣\u00a0 _.-',
    ])
    if rng.random() < 0.15:
        return ''.join(chr(rng.choice([rng.randrange(1, 0x300), rng.randrange(1, 0xd800),
                                       rng.randrange(0xe000, 0x110000)])) for _ in range(rng.randrange(12)))
    return ''.join(rng.choice(alphabet) for _ in range(rng.randrange(60 if rng.random() < 0.5 else 8)))


def generate(rng: random.Random, count: int) -> list:
    cases = []
    for i in range(count):
        program, profile = ('main', 'hook')[i % 2], PROFILES[i // 2 % 2]
        cases.append(['cmd', program, profile, rng.choice(COLUMNS), *command_line(rng, program)])
    for i in range(count // 2):
        text = random_text(rng)
        kind = ('fill', 'int', 'float', 'repr', 'line')[i % 5]
        if kind == 'fill':
            first, rest = rng.choice([('', ''), ('  - ', '    '), ('  ', '  ')])
            # Python never returns when the indent is wider than the line. Neither program does that.
            width = rng.choice([w for w in (1, 2, 3, 4, 5, 8, 11, 20, 40, 80) if w >= len(first)])
            cases.append([kind, str(width), text, first, rest])
        else:
            cases.append([kind, rng.choice(NUMBERS) if kind in ('int', 'float') and rng.random() < 0.3 else text])
    return cases


def fixture(folder: Path) -> None:
    (folder / 'dir').mkdir()
    (folder / 'ok.py').write_text('def f(secret):\n    return False\n')
    (folder / 'dir/inner.py').write_text('def f(secret):\n    return False\n')
    (folder / "it's").write_text('x\n')
    (folder / 'plugin.txt').write_text('x\n')
    (folder / 'words.txt').write_text('alpha\nbeta\n')
    (folder / 'latin1.txt').write_bytes(b'caf\xe9\n')
    (folder / 'model.json').write_text(json.dumps(
        {'charset': 'ab', 'ngram_size': 2, 'counts': {'a': {'a': 10, 'b': 12}, 'b': {'a': 11, 'b': 10}}}))
    (folder / 'broken.json').write_text('{')
    (folder / 'incomplete.json').write_text('{}')
    (folder / 'link.py').symlink_to('ok.py')
    (folder / 'dangling').symlink_to('missing')
    (folder / 'secret.py').write_text("key = 'AKIAIOSFODNN7EXAMPLE'\n")
    for name, target in (('b.json', 'secret.py'), ('empty.json', 'ok.py')):
        done = subprocess.run(
            [str(ROOT / '.venv-plain/bin/detect-secrets'), 'scan', '-n', '--all-files', target],
            cwd=folder, check=True, capture_output=True, text=True)
        (folder / name).write_text(done.stdout)

    current = json.loads((folder / 'b.json').read_text())
    legacy = {
        'exclude': {'files': 'x.*', 'lines': 'y'}, 'generated_at': '2020-01-01T00:00:00Z',
        'plugins_used': [{'name': 'AWSKeyDetector'}, {'name': 'Base64HighEntropyString', 'base64_limit': 4.5},
                         {'name': 'KeywordDetector', 'keyword_exclude': 'z'}],
        'results': {k: [{f: v for f, v in s.items() if f != 'filename'} for s in found]
                    for k, found in current['results'].items()},
        'version': '0.14.3', 'word_list': {'file': None, 'hash': None},
    }

    def with_filter(**extra) -> dict:
        return {**current, 'filters_used': [*current['filters_used'], extra]}

    word_list = 'detect_secrets.filters.wordlist.should_exclude_secret'
    gibberish = 'detect_secrets.filters.gibberish.should_exclude_secret'
    for name, value in {
        'old': legacy,
        'older': {**legacy, 'version': '0.11.0', 'exclude_regex': 'q'},
        'newer': {**current, 'version': '9.0.0'},
        'words': with_filter(path=word_list, min_length=3, file_name='words.txt', file_hash='stale'),
        'shortwords': with_filter(path=word_list, min_length=5, file_name='words.txt', file_hash='stale'),
        'lostwords': with_filter(path=word_list, min_length=3, file_name='nope', file_hash='stale'),
        'gibberish': with_filter(path=gibberish, limit=2.5),
        'ownmodel': with_filter(path=gibberish, limit=2.5, model='model.json', file_hash='stale'),
        'noversion': {k: v for k, v in current.items() if k != 'version'},
        'badversion': {**current, 'version': 'x'},
        'list': [],
        'nofilters': {k: v for k, v in current.items() if k != 'filters_used'},
    }.items():
        (folder / f'{name}.json').write_text(json.dumps(value, indent=2))


# --- the original, in-process -------------------------------------------------------------------

def bits(value):
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        return 'nan' if value != value else str(struct.unpack('<Q', struct.pack('<d', value))[0])
    return [bits(v) for v in value]


def held(value):
    return value if value is None else max(-9 * 10**18, min(9 * 10**18, value))


def original(case: list):
    import contextlib
    import io
    import textwrap

    kind = case[0]
    if kind == 'fill':
        return textwrap.fill(case[2], int(case[1]), initial_indent=case[3], subsequent_indent=case[4])
    if kind == 'repr':
        return repr(case[1])
    if kind == 'line':
        lines = case[1].splitlines()
        return lines[0] if lines else None
    if kind in ('int', 'float'):
        try:
            return held(int(case[1])) if kind == 'int' else bits(float(case[1]))
        except ValueError:
            return None

    from detect_secrets import main as program_main
    from detect_secrets import pre_commit_hook
    from detect_secrets import settings
    from detect_secrets.core.plugins.util import get_mapping_from_secret_type_to_class
    from detect_secrets.filters import gibberish
    from detect_secrets.filters import wordlist

    pre_commit_hook.raise_exception_if_baseline_file_is_unstaged = lambda filename: None
    for cached in (settings.get_settings, settings.get_plugins, settings.get_filters,
                   get_mapping_from_secret_type_to_class, gibberish.get_model, wordlist.get_automaton):
        cached.cache_clear()
    _, program, _, columns, *args = case
    os.environ.pop('COLUMNS', None)
    if columns != 'unset':
        os.environ['COLUMNS'] = columns
    sys.argv = ['detect-secrets' if program == 'main' else 'detect-secrets-hook', *args]
    out, err, status, parsed = io.StringIO(), io.StringIO(), 0, None
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            if program == 'main':
                parsed = program_main.parse_args(args or ['--help'])
            else:
                try:
                    parsed = pre_commit_hook.parse_args(args)
                except ValueError:
                    status = 1
        except SystemExit as e:
            status = e.code or 0
        except Exception:
            return [1, out.getvalue(), CRASH, None]
    return [status, out.getvalue(), err.getvalue(), describe(parsed) if parsed else None]


def describe(ns) -> dict:
    from detect_secrets.settings import get_settings

    def get(name, default=False):
        return getattr(ns, name, default)

    action = get('action', '')
    paths = get('filename' if action == 'audit' else 'path' if action else 'filenames')
    baseline = get('baseline', None)
    settings = get_settings()

    def entries(source: dict) -> list:
        return [[name, *([key, bits(value)] for key, value in config.items() if key != 'path')]
                for name, config in source.items()]

    return {
        'flags': [get('verbose') or 0, get('json'), get('only_allowlisted'), get('all_files'),
                  get('force_use_all_plugins'), get('slim'), get('list_all_plugins'), get('no_verify'),
                  get('only_verified'), get('diff'), get('stats'), get('report'), get('only_real'),
                  get('only_false')],
        'root': ns.custom_root, 'cores': held(ns.num_cores), 'action': action, 'paths': paths,
        'string': get('string', None),
        'limits': [bits(get(f'{name}_limit', None)) for name in ('base64', 'hex', 'gibberish')],
        'baseline': None if baseline is None else [
            ns.baseline_filename, ns.baseline_version, str(len(baseline))],
        # The original keeps its default filters in a set, so their order means nothing.
        'plugins': entries(settings.plugins), 'filters': sorted(entries(settings.filters)),
    }


def worker(source: str, target: str) -> None:
    with open(source) as f:
        cases = json.load(f)
    results = [original(case) for case in cases]
    with open(target, 'w') as f:
        json.dump(results, f)


# --- comparison ---------------------------------------------------------------------------------

def difference(want, got, name: str = '') -> list:
    """Only the parts that differ, one pair of lines each."""
    if type(want) is type(got) and isinstance(want, (list, dict)) and len(want) == len(got):
        keys = want if isinstance(want, dict) else range(len(want))
        return [line for k in keys if want[k] != got[k] for line in difference(want[k], got[k], f'{name}/{k}')]
    return [f'  reference{name} {json.dumps(want)[-900:]}', f'  blood{name} {json.dumps(got)[-900:]}']


def field(text: str) -> str:
    return text.encode().hex() or '-'


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--cases', type=int, default=8000)
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--show', type=int, default=5, help='how many differences to print')
    args = parser.parse_args()
    probe = build('detect_secrets.cli_probe.main', 'cli-probe')
    cases = generate(random.Random(args.seed), args.cases)

    with tempfile.TemporaryDirectory() as temporary:
        base = Path(temporary)
        folder = base / 'tree'
        folder.mkdir()
        fixture(folder)
        env = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'HOME': temporary, 'PYTHONDONTWRITEBYTECODE': '1'}
        want = [None] * len(cases)
        running = []
        for profile in PROFILES:
            picked = [i for i, c in enumerate(cases) if (c[2] if c[0] == 'cmd' else 'plain') == profile]
            for part in range(4):
                chosen = picked[part::4]
                source, target = base / f'{profile}{part}.in', base / f'{profile}{part}.out'
                source.write_text(json.dumps([cases[i] for i in chosen]))
                running.append((chosen, target, subprocess.Popen(
                    [str(ROOT / f'.venv-{profile}/bin/python'), __file__, '--worker', str(source), str(target)],
                    cwd=folder, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)))
        for chosen, target, process in running:
            _, err = process.communicate()
            if process.returncode:
                sys.exit(f'the reference worker failed:\n{err.decode()}')
            for i, result in zip(chosen, json.loads(target.read_text())):
                want[i] = result

        plugins = subprocess.run(
            [str(ROOT / '.venv-plain/bin/detect-secrets'), 'scan', '-n', '--list-all-plugins'],
            cwd=folder, env=env, check=True, capture_output=True, text=True).stdout
        (base / 'plugins').write_text(plugins)
        (base / 'cases').write_text(''.join(' '.join(map(field, c)) + '\n' for c in cases))
        run = subprocess.run([str(probe), str(base / 'cases'), str(base / 'plugins')], cwd=folder, env=env,
                             capture_output=True)
        if run.returncode:
            sys.exit(f'the probe failed with {run.returncode}: {run.stderr.decode()}')
        got = [json.loads(line) for line in run.stdout.decode().split('\n')[:-1]]

    assert len(got) == len(cases)
    counts, reasons, outcomes, shown = collections.Counter(), collections.Counter(), collections.Counter(), 0
    for case, expected, actual in zip(cases, want, got):
        group = ' '.join(case[1:3]) if case[0] == 'cmd' else 'text'
        if case[0] == 'cmd':
            if actual[0] == NOT_PORTED:
                reasons[actual[2].split(': ', 1)[1].split(' ported yet')[0].strip()] += 1
                counts[group, 'not ported'] += 1
                continue
            if expected[2] == CRASH and actual[0] == 1 and actual[2]:
                actual[2] = CRASH
            if actual[3]:
                actual[3]['filters'].sort()
            outcomes['crash' if expected[2] == CRASH else f'status {expected[0]}'
                     + (' (parsed)' if expected[3] else '')] += 1
        same = expected == actual
        counts[group, 'same' if same else 'DIFFERENT'] += 1
        if not same and shown < args.show:
            shown += 1
            print(f'{case}\n' + '\n'.join(difference(expected, actual)) + '\n')
    for (group, verdict), count in sorted(counts.items()):
        print(f'{group:14} {verdict:11} {count}')
    print('reference outcomes compared:', dict(outcomes.most_common()))
    print('not ported, by reason:', dict(reasons.most_common()))
    wrong = sum(count for (_, verdict), count in counts.items() if verdict == 'DIFFERENT')
    print(f'{len(cases)} cases, {wrong} different')
    return 1 if wrong else 0


if __name__ == '__main__':
    if sys.argv[1:2] == ['--worker']:
        worker(*sys.argv[2:])
    else:
        sys.exit(main())
