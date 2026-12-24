#!/usr/bin/env python3
"""Compare whole runs that load custom plugins and filters: `python_samples` and generated ones.

    tools/python_gate.py [--profile plain|extras] [--random N] [--seed N] [-k TEXT] [--show]
                         [--programs DIR] [--probe] [--quick]

Compares exit status, stdout, stderr (for a traceback, its exception), the baseline, and the trace: every
call the samples get, with its arguments, in order. Both programs run in the same place, one after the
other, the port with a Python that has no third-party packages. `declared` counts runs the port refuses where the original waits forever. The
environment blocks the network; `verify_gate.py --programs --custom` compares verification. With --probe, runs `detect_secrets.python_probe` instead
of the programs, on the cases it has options for. --quick runs a part of the cases.
Before the cases, `endings` checks that nothing is lost and no process stays behind however a run ends.
"""
import argparse
import concurrent.futures
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import parity
from refenv import in_group
from refenv import MAC
from refenv import REF
from refenv import ROOT
from refenv import SYSTEM_PYTHON

SAMPLES = ROOT / 'tools/python_samples'
AWS = 'AKIA' + 'IOSFODNN7EXAMPLE'
GITHUB = 'ghp_' + 'wWPw5k4aXcaT4fNP0UcnZwJUVFk6LO0pINUx'
RAISED = [
    "ValueError('plain')", "OSError('disk')", "TypeError('type')", 'StopIteration()', 'SystemExit(7)', "SystemExit('bye')",
    'SystemExit()', "UnicodeDecodeError('utf-8', b'x', 0, 1, 'why')", "KeyError('k')", 'KeyboardInterrupt()',
    "ImportError('mod')", "ModuleNotFoundError('mod')", "Own('mine')", 'EOFError()', "ArgumentTypeError('typed')",
]
RAISES = '''from argparse import ArgumentTypeError  # noqa: F401

from detect_secrets.plugins.base import BasePlugin


class Own(ValueError):
    pass


class Raises(BasePlugin):
    secret_type = 'Raises'

    def __init__(self):
        {init}

    def json(self):
        {json}
        return super().json()

    def verify(self, secret):
        {verify}

    def analyze_string(self, string):
        if 'key' in string:
            yield 'one'
            {scan}


{load}
'''
FILTERS = (
    'by_file by_line by_line_file by_context by_line_context by_secret by_secret_line by_secret_plugin by_secret_context '
    'by_all with_default with_rest no_arguments unknown_argument type_error value_error os_error exits prints '
    'returns_text stateful small Callable instance constant missing is_line_allowlisted is_sequential_string'
).split()
CALM = [f for f in FILTERS if f not in ('exits', 'missing', 'Callable', 'instance', 'constant', 'value_error', 'small')]
PLUGINS = ('simple several lines verified sametype samename twice nothing prints needsargument abstractstring badjson '
           'othername oddsecret syntax noimport static').split()
GOOD = 'simple several lines verified twice oddsecret prints'.split()
VERIFIERS = ('AWSKeyDetector CloudantDetector IbmCloudIamDetector IbmCosHmacDetector MailchimpDetector SlackDetector '
             'SoftlayerDetector StripeDetector TelegramBotTokenDetector').split()
BUILT_IN = 'detect_secrets.filters.'


def files() -> dict:
    data = REF / 'test_data'
    return {
        'secrets.py': (data / 'each_secret.py').read_bytes(),
        'config.yaml': (data / 'config.yaml').read_bytes(),
        'config.ini': (data / 'config.ini').read_bytes(),
        'config.env': (data / 'config.env').read_bytes(),
        'second.txt': b'[section]\nkey = value\npassword = "12345"\nhippo: hippopotamus\n  more\n',
        'plain.txt': b'nothing\nzebra key\nhippo yes 123 124 no\n',
        'allowed.py': (
            f'key = "{GITHUB}"  # pragma: allowlist secret\n# pragma: allowlist nextline secret\n'
            f'password = "{GITHUB}"\nsecret = "{GITHUB}" \n'
        ).encode(),
        'skipme.py': f'key = "{GITHUB}"\n'.encode(),
        'empty.py': b'',
        'blank.py': b'\n\n',
        'latin.py': b'key = "caf\xe9"\n',
        'ends.py': b'key = "abcdefgh1"\r\npassword = "hunter2hunter2"\rsecret = "x"  \x0c\xe2\x80\xa8\n\xe2\x80\xa8key\x1c\nlast key',
        'surrogate.yaml': b'key: "one\\ud800two"\npassword: "hunter2\\nkey"\n',
        'odd.yaml': '{"key": ["é", "hippo"], "b": !!binary "aGlwcG8="}\n'.encode(),
        'quiet/a.py': b'yes = 1\nno = "dunno key"\nhippo = 1234567 12345678\n',
        'quiet/b.txt': b'pass true\nsecret false\nkey password\n',
        'quiet/c.js': b'var password = "correct horse battery";\nvar x = "yes hippo";\n' * 5,
        'words.txt': b'hunter\nEXAMPLE\nhorse\n',
        'gibberish/one.txt': b'hippoqzxjvk\n',
        'gibberish/two.txt': b'hippoqzxjvk\n',
    }


def environment(place: Path) -> dict:
    return {
        **parity.environment(0), 'DS_TRACE': str(place / 'trace'), 'PYTHONPATH': str(place / 'samples'),
        'GIT_CONFIG_GLOBAL': os.devnull, 'PYTHONDONTWRITEBYTECODE': '1', 'DETECT_SECRETS_PYTHON': str(place / 'python'),
    }


def prepare(place: Path, generated: dict) -> None:
    shutil.rmtree(place, ignore_errors=True)
    shutil.copytree(SAMPLES, place / 'samples', ignore=shutil.ignore_patterns('__pycache__'))
    for name in ('plugins', 'custom_filters'):
        shutil.copy(REF / f'testing/{name}.py', place / f'samples/upstream_{name}.py')
    for name, text in generated.items():
        (place / 'samples' / name).write_text(text)
    # Without third-party packages, so the port can't lean on any.
    (place / 'python').write_text(f'#!/bin/sh\nexec {SYSTEM_PYTHON} -S "$@"\n')
    (place / 'python').chmod(0o755)
    for name, data in files().items():
        path = place / 'tree' / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    for command in ('init -q .', 'add .', '-c user.name=x -c user.email=x@x commit -qm x'):
        subprocess.run(['git', *command.split()], cwd=place / 'tree', env=environment(place), check=True, capture_output=True)


def execute(program: Path, args, place: Path, limit: float):
    """Status, stdout and stderr, or `None` if the program never ends."""
    process = subprocess.Popen(
        [str(program), *args], cwd=place / 'tree', env=environment(place), stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
    )
    try:
        out, err = process.communicate(timeout=limit)
    except subprocess.TimeoutExpired:
        # Its workers would wait forever.
        os.killpg(process.pid, signal.SIGKILL)
        process.communicate()
        return None
    return process.returncode, out, err


def run(program: Path, args, place: Path, limit: float):
    done = execute(program, args, place, limit)
    if done is None:
        return None
    status, out, err = done
    baseline = place / 'tree/b.json'
    trace = place / 'trace'
    return {
        # A shell shows the end by SIGINT as 130.
        'status': 130 if status == -signal.SIGINT else status,
        'stdout': clean(out.decode('utf-8', 'surrogateescape')),
        'stderr': log(error(err.decode('utf-8', 'surrogateescape'))),
        'baseline': clean(baseline.read_text()) if baseline.exists() else None,
        'trace': trace.read_text() if trace.exists() else '',
    }


def log(text: str) -> str:
    """Without the names of filters: Python keeps its default ones in a set."""
    return re.sub(r'(Skipping .* due to `)[^`]*`', r'\1`', text)


def clean(text: str) -> str:
    return re.sub(r'"generated_at": "[^"]*"', '"generated_at": ""', text)


def error(text: str) -> str:
    """A traceback becomes its last exception, which is what the port starts its message with."""
    before, found, _ = text.partition('Traceback (most recent call last):\n')
    last = None
    if found:
        # A pool's traceback starts with the worker's, in quotes.
        before = re.sub(r'multiprocessing\.pool\.RemoteTraceback: \n"""\n$', '', before)
        rest = text.rpartition('Traceback (most recent call last):\n')[2].split('\n')
        last = next((line for line in rest if line and not line.startswith(' ')), '')
    else:
        before = ''
        for line in text.splitlines(True):
            crash = re.match(r"detect-secrets(?:-hook)?: (?:'[^']*': )?(?:ValueError: (?=\w+\.\w))?(.*)", line)
            if crash and re.match(r'[\w.]*([Ee]rror|Exception|Interrupt|Iteration|Own)\b', crash[1]):
                last = crash[1]
                break
            before += line
    if last is None:
        return text
    # Each file a worker has started by then repeats the message.
    before = ''.join(dict.fromkeys(before.splitlines(True)))
    return f'{before}CRASH {re.sub("0x[0-9a-f]+", "0x", last)}'


ENDING = """import atexit
import os
import signal
import sys
import time

from detect_secrets.plugins.base import BasePlugin


def last():
    # Long enough to notice a program that doesn't wait for this.
    time.sleep(0.4)
    print('the end')


atexit.register(last)


class Ending(BasePlugin):
    secret_type = 'Ending'

    def analyze_string(self, string):
        if 'key' in string:
            print('worker saw it')
            {action}
        return []
"""


def left(session: int) -> list:
    """The processes of a session."""
    if MAC:
        # There, `ps` doesn't tell sessions. The one group that `start_new_session` makes is as good.
        return [pid for pid, _ in in_group(session)]
    out = []
    for path in Path('/proc').glob('[0-9]*/stat'):
        try:
            words = path.read_text().rpartition(')')[2].split()
        except OSError:
            continue
        if int(words[3]) == session and words[0] != 'Z':
            out.append(path.parent.name)
    return out


def endings(profile: str, programs: Path, top: Path) -> int:
    """Every way the program can end: nothing printed may be lost, and no process may stay behind."""
    many = ('scan', '-n', '-p', '../samples/ending.py', *CALM_FILES)
    one = ('scan', '-n', '-p', '../samples/ending.py', 'plain.txt')
    seen, end = 'worker saw it', 'the end'
    sleep, spin = 'time.sleep(1.5)', 'while True: pass'
    # What custom code does, the arguments, a signal and whether all processes get it, the status, and what
    # stdout must have.
    cases = [
        ('many files', 'pass', many, None, False, 0, (seen, end)),
        ('one file', 'pass', one, None, False, 0, (seen, end)),
        ('baseline', 'pass', (*many, '--baseline', 'b.json'), None, False, 0, (seen, end)),
        ('string', 'pass', ('scan', '-n', '-p', '../samples/ending.py', '--string', 'key'), None, False, 0, (seen, end)),
        ('allowlisted', 'pass', ('scan', '-n', '-p', '../samples/ending.py', '--only-allowlisted', *CALM_FILES),
         None, False, 0, (seen, end)),
        ('list', 'pass', ('scan', '-p', '../samples/ending.py', '--list-all-plugins'), None, False, 0, (end,)),
        ('usage', 'pass', (*one, '--nonsense'), None, False, 2, ()),
        ('rejected', 'pass', (*one, '-f', 'nodot'), None, False, 1, (end,)),
        ('error', 'raise ValueError(1)', one, None, False, 1, (seen, end)),
        ('worker error', 'raise ValueError(1)', many, None, False, 1, (end,)),
        ('exit', 'sys.exit(3)', one, None, False, 3, (seen, end)),
        ('worker exit', 'sys.exit(3)', many, None, False, parity.NOT_PORTED, (end,)),
        ('killed', 'os.kill(os.getpid(), signal.SIGKILL)', one, None, False, 1, ()),
        ('worker killed', 'os.kill(os.getpid(), signal.SIGKILL)', many, None, False, parity.NOT_PORTED, (end,)),
    ]
    for name, args in (('one file', one), ('many files', many)):
        cases += [
            (f'Ctrl-C, {name}', spin, args, signal.SIGINT, True, -signal.SIGINT, ()),
            (f'Ctrl-C asleep, {name}', sleep, args, signal.SIGINT, True, -signal.SIGINT, ()),
            (f'SIGINT to the program, {name}', sleep, args, signal.SIGINT, False, -signal.SIGINT, ()),
            (f'SIGTERM to the program, {name}', sleep, args, signal.SIGTERM, False, -signal.SIGTERM, ()),
            (f'SIGKILL to the program, {name}', sleep, args, signal.SIGKILL, False, -signal.SIGKILL, ()),
        ]
    wrong = 0
    place = top / 'endings'
    for name, action, args, number, everyone, status, texts in cases:
        prepare(place, {'ending.py': ENDING.format(action=action)})
        (place / 'tree/b.json').write_text('{"version": "1.5.0", "plugins_used": [], "filters_used": [], "results": {}}')
        process = subprocess.Popen(
            [str(programs / profile / 'detect-secrets'), *args], cwd=place / 'tree', env=environment(place),
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
        )
        if number:
            time.sleep(0.7)
            (os.killpg if everyone else os.kill)(process.pid, number)
        # Its children may hold the pipes longer, but the program itself must have ended.
        try:
            got = process.wait(20)
        except subprocess.TimeoutExpired:
            got = 'hangs'
        rest = left(process.pid)
        if number:
            # Custom code that sleeps when the program is killed gets to wake up first.
            limit = time.monotonic() + (1 if everyone else 4)
            while rest and time.monotonic() < limit:
                time.sleep(0.05)
                rest = left(process.pid)
        if rest:
            os.killpg(process.pid, signal.SIGKILL)
        out = process.communicate()[0].decode()
        lost = [text for text in texts if text not in out]
        if got != status or rest or lost:
            wrong += 1
            print(f'WRONG    ending/{name}: status {got}, not {status}; {len(rest)} processes left; lost {lost}')
    print(f'{profile}: {len(cases)} endings, {wrong} wrong')
    return wrong


class Case:
    def __init__(self, name, args, hook=False, first=None, generated=None, ordered=True, hippo=None):
        self.name, self.args, self.hook, self.first = name, args, hook, first
        self.generated, self.ordered = generated or {}, ordered
        # Whether the original reports a `Hippo` secret, where the case is worthless if that changes.
        self.hippo = hippo


def compare(case: Case, profile: str, programs: Path, top: Path):
    # The folder's name must not depend on anything, because its path is in the output.
    place = top / 'run'
    program = 'detect-secrets-hook' if case.hook else 'detect-secrets'
    # Built only once: folders are listed in an order that depends on how they were filled.
    prepare(place, case.generated)
    baseline = place / 'tree/b.json'
    if case.first is not None:
        done = execute(parity.reference_bin(profile, 'detect-secrets'), (*ONE, *case.first), place, 25)
        made = done and done[1] or b'{}'
        baseline.write_bytes(made)
    def result(binary):
        if case.first is not None:
            baseline.write_bytes(made)
            subprocess.run(['git', 'add', '.'], cwd=place / 'tree', env=environment(place), check=True, capture_output=True)
        for name, text in case.generated.items():
            (place / 'samples' / name).write_text(text)
        (place / 'trace').unlink(missing_ok=True)
        return run(binary, case.args, place, 25)

    got = result(programs / profile / program)
    if got is None:
        return 'WRONG', '  the port hangs'
    # A pool of the original races while it ends: it may deadlock, or lose what its workers printed. So it
    # gets some attempts to do what the port did.
    for _ in range(40 if any('prints' in word for word in case.args + (case.first or ())) else 6):
        answer = judge(case, result(parity.reference_bin(profile, program)), got)
        if answer[0] in ('same', 'declared', 'refused'):
            break
    # A known gap, see `docs/PARITY.md`. Only after all attempts, because most cases do come out the same.
    return ('declared', '') if answer[0] == 'WRONG' and answer[2:] else answer[:2]


def without_worker_ends(expected: str, got: str) -> str:
    """Without what `atexit` functions of the original's workers printed. This is a difference between the port and the
    original on a Mac, harmless, that this gate accepts: the port's workers never run such functions. The original's
    often do, on some machines nearly always; it depends on how fast the pool kills them. The program's own output must
    be there."""
    while expected.count('the end\n') > max(got.count('the end\n'), 1):
        expected = expected.replace('the end\n', '', 1)
    return expected


def judge(case: Case, expected, got):
    if MAC and expected:
        expected['stdout'] = without_worker_ends(expected['stdout'], got['stdout'])
    if expected and got['stderr'].startswith('CRASH error: '):
        # The probe has no usage text.
        expected['stderr'] = 'CRASH ' + expected['stderr'].strip().rpartition('\n')[2]
    refused = got['status'] == parity.NOT_PORTED and not got['stdout'].startswith('{')
    if expected is None:
        return ('declared', '') if refused and 'waits' in got['stderr'] else ('WRONG', f'  the original hangs: {got}')
    if refused:
        return 'refused', f'  {got["stderr"]}'
    if case.hippo is not None:
        shown = expected['stdout'] + (expected['baseline'] or '')
        if bool(re.search(r'"type": "Hippo"|Secret Type: Hippo|HippoDetector +: True', shown)) != case.hippo:
            return 'WRONG', f'  the original {"does not find" if case.hippo else "finds"} the secret: {shown}'
    expected, got = dict(expected), dict(got)
    if case.args[0] == 'audit':
        # Audit never loads custom code. It names exceptions in its own words.
        for one in (expected, got):
            one['stderr'] = one['stderr'].partition(':')[0].rpartition('.')[2].replace('CRASH ', '')
    if not case.ordered:
        expected['trace'] = got['trace'] = ''
    if 'CRASH' in expected['stderr'] and case.args[0] == '-c' and expected['trace'].startswith(got['trace']):
        # The original's worker goes on with other files until it is stopped.
        expected['trace'] = got['trace']
    bad = [f'  {key}:\n    original {expected[key]!r}\n    port     {got[key]!r}' for key in expected if expected[key] != got[key]]
    if len(bad) == 1 and 'CRASH' in expected['stderr'] and any('prints' in word for word in case.args) \
            and drops_lines(expected['stdout'], got['stdout']):
        return 'WRONG', bad[0], 'lost'
    return ('WRONG', '\n'.join(bad)) if bad else ('same', '')


def drops_lines(expected: str, got: str) -> bool:
    """Whether `got` is `expected` without some of what a worker printed before the scan failed."""
    rest = iter(expected)
    return len(got) < len(expected) and all(letter in rest for letter in got)


def plugin(name: str):
    return ('-p', f'../samples/{name}.py')


def custom(name: str):
    return ('-f', f'../samples/acme_filters.py::{name}')


def dotted(name: str):
    return ('-f', f'acme_filters.{name}')


ALL = ('--all-files', '.')
ONE = ('-c', '1')
# An empty file ends `--only-allowlisted` with a traceback.
CALM_FILES = ('allowed.py', 'secrets.py', 'config.ini', 'config.yaml', 'plain.txt')


def fixed(profile: str) -> list:
    out = []

    def add(name, *args, **known):
        out.append(Case(name, args, **known))

    for name in (*PLUGINS, 'upstream_plugins'):
        for note in ('-n', '--only-verified', None):
            options = (*plugin(name), *((note,) if note else ()))
            label = f'{name}/{(note or "verify").strip("-")}'
            add(f'{label}/tree', *ONE, 'scan', *options, *(ALL if note == '-n' else ('--all-files', 'quiet')))
            add(f'{label}/file', 'scan', *options, 'plain.txt')
            add(f'{label}/eager', 'scan', *options, 'second.txt')
            add(f'{label}/string', 'scan', *options, '--string', 'yes 1234567 hippo key pass')
            add(f'{label}/allowlisted', 'scan', *options, '--only-allowlisted', *CALM_FILES)
            add(f'{label}/hook', *options, 'plain.txt', 'quiet/a.py', 'quiet/a.py', 'ends.py', hook=True)
            add(f'{label}/hook-json', *options, '--json', 'quiet/a.py', 'second.txt', hook=True)
        add(f'{name}/list', 'scan', *plugin(name), '--list-all-plugins')
        add(f'{name}/nothing', 'scan', '-n', *plugin(name), 'nope', 'nope2')
        made = ('scan', '-n', *plugin(name), *ALL)
        add(f'{name}/update', *ONE, 'scan', '-n', '--baseline', 'b.json', *ALL, first=made)
        add(f'{name}/update-again', *ONE, 'scan', '-n', '--baseline', 'b.json', *plugin(name), *ALL, first=made)
        add(f'{name}/update-disabled', 'scan', '-n', '--baseline', 'b.json', '--disable-plugin', 'JwtTokenDetector', 'plain.txt', first=made)
        add(f'{name}/list-update', 'scan', '-n', '--baseline', 'b.json', '--list-all-plugins', first=made)
        add(f'{name}/force', 'scan', '-n', '--baseline', 'b.json', '--force-use-all-plugins', 'plain.txt', first=made)
        add(f'{name}/hook-known', '-n', '--baseline', 'b.json', 'plain.txt', 'ends.py', hook=True, first=made)
        add(f'{name}/hook-new', '-n', '--baseline', 'b.json', 'plain.txt', hook=True, first=('scan', '-n', *plugin(name), 'quiet/a.py'))
        add(f'{name}/audit', 'audit', '--report', 'b.json', first=made)
        add(f'{name}/audit-stats', 'audit', '--stats', 'b.json', first=made)
    for name in FILTERS:
        for how, option in (('file', custom(name)), ('dotted', dotted(name))):
            add(f'{name}/{how}/tree', *ONE, 'scan', '-n', *option, *ALL)
            add(f'{name}/{how}/one', 'scan', '-n', *option, 'secrets.py')
            add(f'{name}/{how}/string', 'scan', '-n', *option, '--string', f'key {AWS}')
            add(f'{name}/{how}/allowlisted', 'scan', '-n', *option, '--only-allowlisted', *CALM_FILES)
            add(f'{name}/{how}/hook', '-n', *option, 'secrets.py', 'ends.py', hook=True)
            add(f'{name}/{how}/plugins', *ONE, 'scan', '-n', *option, *plugin('lines'), *plugin('several'), *ALL)
            add(f'{name}/{how}/verified', 'scan', *option, *plugin('verified'), 'quiet/a.py')
            if name not in ('exits', 'value_error'):
                add(f'{name}/{how}/update', *ONE, 'scan', '-n', '--baseline', 'b.json', *ALL, first=('scan', '-n', *option, *ALL))
    for raised in RAISED:
        for place in ('init', 'json', 'scan', 'load', 'verify'):
            text = RAISES.format(**{key: f'raise {raised}' if key == place else 'pass' for key in ('init', 'json', 'scan', 'load', 'verify')})
            known = {'generated': {'raises.py': text}}
            option = plugin('raises')
            label = f'raises/{raised}/{place}'
            add(f'{label}/one', 'scan', '-n', *option, 'plain.txt', **known)
            add(f'{label}/two', *ONE, 'scan', '-n', *option, 'config.env', 'plain.txt', **known)
            add(f'{label}/hook', '-n', *option, 'plain.txt', hook=True, **known)
            add(f'{label}/string', 'scan', '-n', *option, '--string', 'key', **known)
            if place == 'verify':
                add(f'{label}/verified', 'scan', *option, 'quiet/b.txt', **known)
                add(f'{label}/verified-two', *ONE, 'scan', '--only-verified', *option, 'quiet/b.txt', 'quiet/a.py', **known)
                add(f'{label}/verified-string', 'scan', *option, '--string', 'key', **known)
                add(f'{label}/verified-hook', *option, 'quiet/b.txt', hook=True, **known)
    edited = r'''{"version": "1.5.0", "plugins_used": [%s], "filters_used": [%s], "results": {}}'''
    for label, plugins, filters in (
        ('missing-plugin', '{"name": "X", "path": "file:///nope/x.py"}', ''),
        ('not-in-file', '{"name": "X", "path": "file://../samples/simple.py"}', ''),
        ('relative', '{"name": "HippoDetector", "path": "file://../samples/simple.py"}', ''),
        ('no-scheme', '{"name": "HippoDetector", "path": "../samples/simple.py"}', ''),
        ('options', '{"name": "Ant", "size": 4, "path": "file://../samples/several.py"}', ''),
        ('bad-options', '{"name": "Ant", "sise": 4, "path": "file://../samples/several.py"}', ''),
        ('built-in-with-path', '{"name": "AWSKeyDetector", "path": "file://../samples/samename.py"}', ''),
        ('missing-filter-file', '{"name": "JwtTokenDetector"}', '{"path": "file:///nope/f.py::x"}'),
        ('missing-filter', '{"name": "JwtTokenDetector"}', '{"path": "file://../samples/acme_filters.py::nope"}'),
        ('missing-module', '{"name": "JwtTokenDetector"}', '{"path": "no_such.module"}'),
        ('missing-attribute', '{"name": "JwtTokenDetector"}', '{"path": "acme_filters.nope"}'),
        ('missing-built-in', '{"name": "JwtTokenDetector"}', '{"path": "detect_secrets.filters.heuristic.nope"}'),
        ('other-scheme', '{"name": "JwtTokenDetector"}', '{"path": "http://x.y/z"}'),
        ('no-dot', '{"name": "JwtTokenDetector"}', '{"path": "nodot"}'),
        ('no-function', '{"name": "JwtTokenDetector"}', '{"path": "file://../samples/acme_filters.py"}'),
        ('filter-options', '{"name": "KeywordDetector"}', '{"path": "acme_filters.by_secret", "limit": 3, "z": [1.0]}'),
        ('util', '{"name": "KeywordDetector"}', '{"path": "detect_secrets.filters.util.compute_file_hash"}'),
    ):
        known = {'generated': {'made.json': edited % (plugins, filters)}}
        update = ('--baseline', '../samples/made.json')
        add(f'baseline/{label}/one', 'scan', '-n', *update, 'plain.txt', **known)
        add(f'baseline/{label}/tree', *ONE, 'scan', '-n', *update, *ALL, **known)
        add(f'baseline/{label}/allowlisted', 'scan', '-n', *update, '--only-allowlisted', *ALL, **known)
        add(f'baseline/{label}/string', 'scan', '-n', *update, '--string', 'key', **known)
        add(f'baseline/{label}/hook', '-n', *update, 'plain.txt', hook=True, **known)
        add(f'baseline/{label}/nothing', 'scan', '-n', *update, 'nope', 'nope2', **known)
    for level in ('-v', '-vv'):
        for name in ('simple', 'several', 'lines', 'verified'):
            for note, option in (('plain', ()), ('by_line', custom('by_line')), ('by_secret', dotted('by_secret'))):
                known = (*plugin(name), *option)
                label = f'log{level}/{name}/{note}'
                add(f'{label}/tree', *ONE, 'scan', level, '-n', *known, *CALM_FILES)
                add(f'{label}/one', 'scan', level, '-n', *known, 'secrets.py')
                add(f'{label}/string', 'scan', level, '-n', *known, '--string', f'key {AWS} hippo')
                add(f'{label}/allowlisted', 'scan', level, '-n', *known, '--only-allowlisted', *CALM_FILES)
                add(f'{label}/hook', level, '-n', *known, 'second.txt', 'plain.txt', hook=True)
        add(f'log{level}/no-files', 'scan', level, '-n', *plugin('simple'), 'latin.py', 'nope', 'empty.py')
    for label, option in (
        ('no-file', ('-p', 'nope.py')), ('folder', ('-p', 'quiet')), ('text', ('-p', 'plain.txt')), ('no-value', ('-p',)),
        ('filter-no-file', ('-f', 'nope.py::x')), ('filter-text', ('-f', 'plain.txt::x')), ('filter-two', ('-f', '../samples/acme_filters.py::a::b')),
        ('filter-url', ('-f', 'file://../samples/acme_filters.py::by_secret')), ('filter-no-function', ('-f', 'file://../samples/acme_filters.py')),
        ('filter-http', ('-f', 'http://x')), ('module', ('-f', 'os.path')), ('exists', ('-f', 'os.path.exists')), ('c-function', ('-f', 'os.getcwd')),
        ('regex-filter', ('-f', BUILT_IN + 'regex.should_exclude_line')), ('disabled', ('--disable-plugin', 'HippoDetector', *plugin('simple'))),
        ('here', ('-f', 'local.f')),
    ):
        known = {'generated': {}}
        add(f'option/{label}/scan', 'scan', '-n', *option, 'plain.txt', **known)
        add(f'option/{label}/hook', '-n', *option, 'plain.txt', hook=True, **known)
    if profile == 'extras':
        # How often the original merges the gibberish model depends on how it runs. This secret, which only the
        # custom plugin finds, scores 4.92266 after one merge, 4.92399 after two and 4.92443 after three. So
        # each limit lets it through after some number of merges, and not after one less.
        one, two = 'gibberish/one.txt', 'gibberish/two.txt'
        for needed, limit in ((2, '4.9233'), (3, '4.9242')):
            options = ('-n', *plugin('simple'), '--gibberish-limit', limit)
            made = ('scan', *options, one)
            known = ('-n', '--baseline', 'b.json', '--gibberish-limit', limit)
            # A baseline adds a merge, and so does a scan of several files.
            for label, first, given, merges in (('new', None, options, 1), ('update', made, known, 2)):
                # On a Mac, workers start afresh, so they merge it once.
                in_workers = 1 if MAC else merges + 1
                name = f'gibberish/{needed}-merges/{label}'
                few, many = {'first': first, 'hippo': merges >= needed}, {'first': first, 'hippo': in_workers >= needed}
                add(f'{name}/one-file', 'scan', *given, one, **few)
                add(f'{name}/two-files', 'scan', *given, one, two, ordered=False, **many)
                add(f'{name}/one-core', *ONE, 'scan', *given, one, two, **many)
                add(f'{name}/string', 'scan', *given, '--string', 'hippoqzxjvk', **few)
                add(f'{name}/hook', *given, one, two, hook=True, **few)
    return out


def generated_case(number: int, seed: int, profile: str) -> Case:
    rng = random.Random(f'{seed}/{number}/{profile}')
    some = rng.random
    options = []
    names = rng.sample(GOOD, rng.choice((0, 1, 1, 2, 3)))
    for name in names:
        options += plugin(name)
    chosen = rng.sample(CALM, rng.choice((0, 1, 2, 3) if names else (1, 2, 3)))
    if some() < 0.05:
        chosen.append(rng.choice(FILTERS))
    for name in chosen:
        options += rng.choice((custom, custom, dotted))(name)
    quiet = False
    if some() < 0.7:
        options.append('-n')
    else:
        quiet = True
        if some() < 0.4:
            options.append('--only-verified')
    if some() < 0.1:
        options.append(rng.choice(('-v', '-vv')))
    if some() < 0.2:
        options += ('--exclude-lines', rng.choice(('hippo', '^#', '(', 'secret')))
    if some() < 0.2:
        options += ('--exclude-secrets', rng.choice(('[0-9]{3}', 'key$', '^hunter')))
    if some() < 0.15:
        options += ('--exclude-files', rng.choice(('config', r'\.py$')))
    if some() < 0.15:
        options += ('--hex-limit', '1.5')
    if some() < 0.15:
        options += ('--disable-filter', BUILT_IN + rng.choice(('allowlist.is_line_allowlisted', 'heuristic.is_sequential_string', 'heuristic.is_non_text_file')))
    if some() < 0.15:
        options += ('--disable-plugin', rng.choice(('KeywordDetector', 'AWSKeyDetector', 'GitHubTokenDetector')))
    if profile == 'extras' and some() < 0.3:
        options += ('--word-list', 'words.txt')
    if profile == 'extras' and some() < 0.3:
        options += ('--gibberish-limit', rng.choice(('2.5', '5')))
    every = ['quiet/a.py', 'quiet/b.txt', 'quiet/c.js'] if quiet else [f for f in files() if f != 'words.txt']
    paths = rng.sample(every, rng.randint(1, min(6, len(every)))) if some() < 0.7 else ['--all-files', 'quiet' if quiet else '.']
    ordered = some() < 0.8 or '-v' in options or '-vv' in options or not {'lines', 'prints', 'stateful'}.isdisjoint([*names, *chosen])
    front = ONE if ordered else ()
    kind = rng.choice(('scan', 'scan', 'scan', 'allowlisted', 'string', 'update', 'hook', 'hook', 'hook-update'))
    label = f'random/{seed}/{number}/{kind}'
    first = ('scan', *options, *paths) if kind.endswith('update') else None
    if first:
        # The baseline names the custom code, so the second run may do without the options.
        options = [*options] if some() < 0.3 else ['-n']
        options += ('--baseline', 'b.json')
    if kind.startswith('hook'):
        named = [p for p in paths if p in files()] or ['plain.txt' if not quiet else 'quiet/a.py']
        if some() < 0.3:
            options.append('--json')
        return Case(label, (*options, *named), hook=True, first=first)
    if kind == 'string':
        text = rng.choice(('hippo key', f'password = "{GITHUB}"', 'yes 1234567 secret', '', 'é key 12345678'))
        # An empty text means a normal scan.
        return Case(label, (*ONE, 'scan', *options, '--string', text, 'plain.txt', 'config.ini'), first=first)
    if kind == 'allowlisted':
        options.append('--only-allowlisted')
    if some() < 0.2:
        options.append('--slim')
    return Case(label, (*front, 'scan', *options, *paths), first=first, ordered=ordered)


def fits_probe(case: Case) -> bool:
    """Whether the case only has options of the probe, and reaches what the probe does."""
    known = {'-c', 'scan', '-n', '-p', '-f', '--string', '--only-allowlisted'}
    return (
        not case.hook and case.first is None and '-n' in case.args
        and all(word in known for word in case.args if word.startswith('-'))
        and '' not in case.args and not case.name.startswith('option/')
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--profile', choices=['plain', 'extras'], default='plain')
    parser.add_argument('--random', type=int, default=300, metavar='N')
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--jobs', type=int, default=6)
    parser.add_argument('-k', metavar='TEXT', default='')
    parser.add_argument('--show', action='store_true')
    parser.add_argument('--programs', type=Path, help='a build folder to use as it is')
    parser.add_argument('--probe', action='store_true')
    parser.add_argument('--quick', action='store_true')
    args = parser.parse_args()
    if args.probe and args.profile != 'plain':
        parser.error('the probe has only the plain profile')
    parity.check_reference()
    (parity.CACHE / 'home').mkdir(parents=True, exist_ok=True)
    if args.probe:
        parity.build('detect_secrets.python_probe.main', 'python-probe/plain/detect-secrets')
        args.programs = parity.BUILD / 'python-probe'
    elif not args.programs:
        for name, entry in parity.ENTRIES[args.profile].items():
            parity.build(entry, f'{args.profile}/{name}')
    programs = (args.programs or parity.BUILD).resolve()
    cases = fixed(args.profile) + [generated_case(n, args.seed, args.profile) for n in range(args.random)]
    cases = [case for case in cases if args.k in case.name and (not args.probe or fits_probe(case))]
    if args.quick:
        # A prime, so that every kind of case gets its turn.
        cases = cases[::11]
    counts = dict.fromkeys(('same', 'declared', 'refused', 'WRONG'), 0)
    wrong = 0
    with tempfile.TemporaryDirectory(prefix='ds-python-') as top:
        if not args.probe and args.k in 'endings':
            wrong = endings(args.profile, programs, Path(top))

        def work(item):
            number, case = item
            folder = Path(top) / str(number)
            folder.mkdir()
            try:
                return case, *compare(case, args.profile, programs, folder)
            finally:
                shutil.rmtree(folder, ignore_errors=True)

        with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
            for case, result, detail in pool.map(work, enumerate(cases)):
                counts[result] += 1
                if result in ('WRONG', 'refused'):
                    print(f'{result:8} {case.name}: {" ".join(case.args)}')
                    if case.first and args.show:
                        print(f'  after {" ".join(case.first)}')
                    if args.show:
                        print(detail)
    print(f'{args.profile}: ' + ', '.join(f'{count} {name.lower()}' for name, count in counts.items()))
    return 1 if wrong or counts['WRONG'] or counts['refused'] else 0


if __name__ == '__main__':
    sys.exit(main())
