#!/usr/bin/env python3
"""Compare `detect-secrets audit` with the reference on random baselines, trees and answers.

    .venv-plain/bin/python tools/audit_gate.py [--cases N] [--seed N] [--jobs N]
    .venv-extras/bin/python tools/audit_gate.py
    .venv-plain/bin/python tools/audit_gate.py --detectors REF

Both programs run in copies of the same directory, through pipes and through pseudo-terminals. Exit
status, stdout, stderr and every file left behind are compared. Where the reference ends with a
traceback, stderr only has to say something, as in `tools/parity.py`.

By default the detectors on both sides are the stand-ins in `tools/audit_fakes`, so this checks nothing
about the real ones. `--detectors REF` takes `src/detect` and `src/model` from a git ref instead, runs
the untouched reference, and uses lines from upstream's test files. `--detectors .` uses `src` as it is.
"""
import argparse
import copy
import fcntl
import json
import os
import pty
import random
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import termios
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha1
from pathlib import Path

from detect_secrets import settings
from detect_secrets.core.plugins.util import get_mapping_from_secret_type_to_class
from detect_secrets.core.scan import _get_lines_from_file
from detect_secrets.filters import wordlist
from detect_secrets.util.code_snippet import get_code_snippet
from detect_secrets.util.inject import call_function_with_arguments
from parity import environment
from refenv import BLOOD
from refenv import CACHE
from refenv import check_reference
from refenv import LINKER
from refenv import MAC
from refenv import REF
from refenv import reference_bin
from refenv import ROOT

sys.path.insert(0, str(ROOT / 'tools/audit_fakes'))
import fakes    # noqa: E402

PROFILE = 'extras' if wordlist.is_feature_enabled() else 'plain'
VERIFY = 'detect_secrets.filters.common.is_ignored_due_to_verification_policies'
WORD_LIST = 'detect_secrets.filters.wordlist.should_exclude_secret'
GIBBERISH = 'detect_secrets.filters.gibberish.should_exclude_secret'
MODEL = REF / 'detect_secrets/filters/gibberish/rfc.model'
STAMP = re.compile(rb'("generated_at": ")[^"]*(")')
ENTROPY = ('Base64HighEntropyString', 'HexHighEntropyString')
TYPES = {kind: cls.__name__ for kind, cls in get_mapping_from_secret_type_to_class().items()}


def build(detectors: str) -> Path:
    if detectors == '.':
        top = ROOT
        out = ROOT / 'build/audit-probe'
        out.parent.mkdir(exist_ok=True)
    else:
        top = CACHE / f'audit-{re.sub("[^a-z0-9]", "-", detectors)}-{PROFILE}'
        shutil.rmtree(top / 'src', ignore_errors=True)
        top.mkdir(parents=True, exist_ok=True)
        shutil.copytree(ROOT / 'src', top / 'src')
        for name in ('package.blood', 'package.lock'):
            shutil.copy(ROOT / name, top)
        shutil.rmtree(top / 'src/detect')
        # The other probes may use more of the detectors than there is here.
        for path in (top / 'src').glob('*_probe.blood'):
            if path.name != 'audit_probe.blood':
                path.unlink()
        if detectors == 'fake':
            shutil.copy(ROOT / 'tools/audit_fakes/fakes.blood', top / 'src')
        else:
            shutil.rmtree(top / 'src/model')
            tar = subprocess.run(['git', 'archive', detectors, 'src/detect', 'src/model'], cwd=ROOT, check=True,
                                 capture_output=True).stdout
            subprocess.run(['tar', '-x'], cwd=top, input=tar, check=True)
        out = top / 'probe'
    subprocess.run([str(BLOOD), 'build', 'detect_secrets.audit_probe.main', '-o', str(out)], cwd=top,
                   env={'BLOOD_CC': LINKER, **os.environ}, check=True, stdout=subprocess.DEVNULL)
    return out


# Trees

NAMES = ['a.py', 'b.yaml', 'c.txt', 'd', 'e.ini', 'sub/f.env', 'sub/g.yml', '\u00e9 \u65e5.txt', 'z\udce9.txt']
if MAC:
    # Its file systems only take names in UTF-8.
    NAMES.pop()


def fake_secret(rng) -> str:
    # Few letters and bodies, so that secrets repeat.
    letter = rng.choice('AABHIIIJJJOOOPV@')
    if letter == 'O' and rng.random() < 0.2:
        return letter
    if rng.random() < 0.12:
        return letter + ''.join(rng.choice('12_\u03a3\u0130\u00e9\u00dc') for _ in range(rng.randrange(1, 5)))
    return letter + rng.choice(['1', '2', '12', '12345', '123456789', '55555', '1_2'])


REAL_LINES = []


def real_lines() -> list:
    """Lines of upstream's test files. No token is written down here."""
    if not REAL_LINES:
        for path in [*(REF / 'test_data').glob('*.*'), *(REF / 'test_data/files').iterdir()]:
            if path.is_file() and path.stat().st_size < 50_000:
                REAL_LINES.extend(line for line in path.read_text().split('\n') if len(line) < 400)
    return REAL_LINES


def random_line(rng, real: bool) -> str:
    if real and rng.random() < 0.8:
        line = rng.choice(real_lines())
        if rng.random() < 0.1:
            line = line.upper() if rng.random() < 0.5 else line.replace('"', "'")
        return line
    value = ' '.join(fake_secret(rng) for _ in range(rng.choice([1, 1, 1, 2])))
    if rng.random() < 0.6:
        value = f'"{value}"'
    pad = rng.choice(['', '', '', ' ', '\t', '\u3000', '\x0c'])
    return rng.choice([
        value, f'key = {value}', f'key{rng.randrange(9)}: {value}', f'  - {value}', f'# {value}', '', '', 'plain text',
        '[section]', f'x\u03a3 {value}\u03a3', f'\u0130\u0130 {value}', f'say({value}, {value})', f'  {value}', 'key: |',
        f'k: "\\ud83d {fake_secret(rng)}"', f'name: "P\\ud83d1 {fake_secret(rng)}"' if rng.random() < 0.2 else 'a: 1', '1', '12',
        value.lower() + ' ' + value,
    ]) + pad


def random_file(rng, name: str, real: bool) -> bytes:
    if rng.random() < 0.04:
        return rng.choice([b'', b'\n', b'A1\xff\n', b' \n \n'])
    size = rng.choice([1, 2, 5, 12, 30])
    if real and rng.random() < 0.3:
        return rng.choice([p for p in (REF / 'test_data').glob('config*')]).read_bytes()
    if name.endswith(('.yaml', '.yml')) and rng.random() < 0.7:
        lines = [f'k{i}: {fake_secret(rng)}' if rng.random() < 0.6 and not real else f'k{i}: "{i}"' if rng.random() < 0.3
                 else f'k{i}: {json.dumps(random_line(rng, real).strip())}' for i in range(size)]
    elif rng.random() < 0.5:
        lines = [f'k{i} = {random_line(rng, real).strip()}' for i in range(size)]
        if rng.random() < 0.6:
            lines.insert(0, '[top]')
    else:
        lines = [random_line(rng, real) for _ in range(size)]
    end = rng.choice(['\n', '\n', '\n', '\r\n', '\r'])
    return (end.join(lines) + rng.choice([end, end, ''])).encode('utf-8', 'surrogateescape')


def random_tree(rng, real: bool) -> dict:
    return {name: random_file(rng, name, real) for name in rng.sample(NAMES, rng.choice([1, 2, 3, 5]))}


# Baselines

def find_all(name: str) -> list:
    """Everything the plugins find in one file, in some of the ways a scan can read it."""
    out = []
    try:
        for lines in _get_lines_from_file(name):
            stripped = [line.rstrip() for line in lines]
            for number, line in enumerate(stripped, start=1):
                for plugin in settings.get_plugins():
                    out += call_function_with_arguments(
                        plugin.analyze_line, filename=name, line=line, line_number=number,
                        context=get_code_snippet(stripped, number),
                    )
    except Exception:       # The scan itself would fail here.
        pass
    # Each once, because the reference has no fixed order for secrets that differ only in `filename`.
    unique = {(s.line_number, s.secret_hash, s.type): s for s in out}
    return [unique[key] for key in sorted(unique)]


def random_plugins(rng) -> list:
    out = [{'name': name} for name in rng.sample(list(TYPES.values()), rng.choice([0, 3, 27]))]
    for plugin in out:
        if plugin['name'] in ENTROPY and rng.random() < 0.7:
            plugin['limit'] = rng.choice([3, 4.5, 0, 8, 1.0, 2])
        if plugin['name'] == 'KeywordDetector' and rng.random() < 0.5:
            plugin['keyword_exclude'] = rng.choice(['', None, 'plain', 'x'])
        if rng.random() < 0.02:
            plugin['path'] = 'file:///nowhere.py'
        if rng.random() < 0.004:
            plugin[rng.choice(['bad', 'limit'])] = rng.choice([9, 'x', -1])
    if rng.random() < 0.02:
        out.append({'name': 'CustomDetector', 'path': f'file://{REF}/testing/plugins.py'})
    if rng.random() < 0.01:
        out.append({'name': 'NoSuchDetector'})
    return out


def random_filters(rng) -> list:
    out = [{'path': 'detect_secrets.filters.heuristic.is_lock_file'}, {'path': 'detect_secrets.filters.allowlist.x', 'y': [1]}]
    out = rng.sample(out, rng.randrange(3))
    if rng.random() < 0.15:
        # The reference then verifies what it finds, against the blocked proxy.
        out.append({'path': VERIFY, 'min_level': 2})
    if PROFILE == 'extras' or rng.random() < 0.01:
        if rng.random() < 0.5:
            out.append({'path': GIBBERISH, 'limit': 3.7})
            if rng.random() < 0.4:
                out[-1].update(model=rng.choice(['m.model'] * 6 + ['nope', 'words']), file_hash='old')
        if rng.random() < 0.2:
            out.append({'path': WORD_LIST, 'min_length': 3, 'file_name': rng.choice(['words'] * 5 + ['nope']), 'file_hash': 'old'})
    return out


def random_baseline(rng, found: dict, mode: str) -> bytes:
    results = {}
    # Neighbours with one hash, which `--diff` skips together.
    repeat = mode == 'diff' and rng.random() < 0.3
    for name, secrets in found.items():
        keep = rng.sample(secrets, min(len(secrets), rng.choice([1, 3, 3, 8])))
        items, seen = [], set()
        for secret in keep:
            item = secret.json()
            item['is_verified'] = rng.random() < 0.1
            chance = 0.35 if mode != 'label' else 0.15
            if rng.random() < chance:
                item['is_secret'] = rng.random() < 0.5
            if rng.random() < 0.12:
                item['line_number'] = max(1, item['line_number'] + rng.choice([-2, -1, 1, 2, 7, 500]))
            if rng.random() < 0.06:
                item['hashed_secret'] = sha1(rng.choice([b'', b'x', b'A1'])).hexdigest()
            if repeat and rng.random() < 0.7:
                item['hashed_secret'] = sha1(b'A1').hexdigest()
            if rng.random() < 0.012:
                del item['line_number']
            elif rng.random() < 0.008:
                item['line_number'] = 0
            if rng.random() < 0.05:
                item['type'] = rng.choice(list(TYPES))
            if rng.random() < 0.004:
                item['type'] = 'No Such Type'
            if rng.random() < 0.015:
                item['filename'] = rng.choice([*found, 'gone.txt', 'sub', '\ud800', 'x\0y'])
            key = (item.get('line_number', 0), item['hashed_secret'], item['type'])
            if key not in seen:
                items.append(item)
                seen.add(key)
        if items:
            results[name] = items
    if results and rng.random() < 0.08:
        name = rng.choice(list(results))
        results[rng.choice(['gone.txt', 'sub', '\ud800.txt', 'e\0f'])] = copy.deepcopy(results[name])
    data = {'version': '1.5.0', 'plugins_used': random_plugins(rng), 'filters_used': random_filters(rng), 'results': results,
            'generated_at': '2020-01-01T00:00:00Z'}
    pick = rng.random()
    if pick < 0.05:
        data['version'] = rng.choice(['1.0.3', '1.4.0', '2.0.0'])
    elif pick < 0.1:
        data['version'] = rng.choice(['0.11.0', '0.12.0', '0.14.3'])
        del data['filters_used']
        data.update(rng.choice([{}, {'exclude': {'files': 'x', 'lines': None}}, {'word_list': {'file': None, 'hash': None}}]))
        for plugin in data['plugins_used']:
            if 'limit' in plugin:
                plugin['hex_limit' if plugin['name'].startswith('Hex') else 'base64_limit'] = plugin.pop('limit')
            elif plugin['name'] in ENTROPY:
                plugin['hex_limit' if plugin['name'].startswith('Hex') else 'base64_limit'] = 4
    if rng.random() < 0.04:
        del data[rng.choice(list(data))]
    if rng.random() < 0.02:
        return rng.choice([b'', b'{', b'[]', b'{}', b'"x"', b'{"version": "1.5.0"}', b'\xff', b'{"version": 1}'])
    return json.dumps(data, indent=2).encode()


# Answers

def random_answers(rng) -> bytes:
    style = rng.random()
    words = ['y', 'n', 's', 'b'] if style < 0.6 else [
        'y', 'n', 's', 'b', 'b', 'q', 'Y', 'No', 'skip', 'x', '', ' y', 'yes please', '\u017f', '\u00e9', '\u00df', '1', 'QUIT', '?',
        'y' * 98, 'x' * 99, 'n' * 100, 's' * 250, '\x1by',
    ]
    lines = [rng.choice(words) for _ in range(rng.choice([0, 1, 3, 10, 40]))]
    if rng.random() < 0.7:
        lines.append('q')
    end = '\r' if rng.random() < 0.05 else '\r\n' if rng.random() < 0.05 else '\n'
    data = (end.join(lines) + (end if rng.random() < 0.9 else '')).encode()
    if rng.random() < 0.06:
        at = rng.randrange(len(data) + 1)
        data = data[:at] + rng.choice([b'\xff', b'\xc3', b'\0', b'\xe2\x82', b'\xed\xa0\x80', b'\r']) + data[at:]
    return data


class Case:
    def __init__(self, number: int, seed: int, real: bool):
        rng = random.Random(seed * 1_000_003 + number)
        self.number = number
        self.tree = random_tree(rng, real)
        self.mode = rng.choices(['label', 'diff', 'report', 'stats'], [55, 20, 17, 8])[0]
        self.args = {
            'label': [], 'diff': ['--diff'],
            'stats': ['--stats'] + rng.choice([[], ['--json'], ['--json', '--report']]) + (['--diff'] if rng.random() < 0.05 else []),
            'report': ['--report'] + rng.choice([[], [], ['--only-real'], ['--only-false']]) + rng.choice([[], [], ['--json']]),
        }[self.mode]
        self.files = ['b.json'] if rng.random() < 0.98 else [rng.choice(['nope.json', 'sub'])]
        if '--diff' in self.args:
            self.files.append(rng.choice(['c.json'] * 40 + self.files))
        self.answers = random_answers(rng)
        self.way = rng.choices(['pipe', 'merged', 'pty', 'pty-merged', 'pty-out', 'pty-in', 'ctrl-c'], [6, 1, 3, 2, 1, 1, 1])[0]
        if self.mode in ('stats', 'report') and self.way == 'ctrl-c':
            self.way = 'pipe'
        self.env = {**environment(rng.randrange(100)), 'PYTHONDONTWRITEBYTECODE': '1'}
        for name, values in {
            'CLICOLOR': [None] * 5 + ['0', '1', ''], 'CLICOLOR_FORCE': [None] * 5 + ['0', '1', ''],
            'TERM': [None] * 8 + ['dumb', 'linux', 'nope', ''], 'LC_ALL': [None] * 6 + ['en_US.UTF-8', 'C', ''],
        }.items():
            value = rng.choice(values)
            if value is not None:
                self.env[name] = value
        if rng.random() < 0.05:
            del self.env['TERM']
        self.label_rng = rng
        self.readonly = rng.random() < 0.01

    def lay_out(self, base: Path) -> None:
        """Writes the tree, with baselines made from what the plugins find in it."""
        (base / 'sub').mkdir(parents=True)
        for name, data in self.tree.items():
            (base / name).write_bytes(data)
        (base / 'words').write_text('plain\nwords\n')
        shutil.copy(MODEL, base / 'm.model')
        home = os.getcwd()
        os.chdir(base)
        try:
            found = {name: find_all(name) for name in self.tree}
        finally:
            os.chdir(home)
        for name in ('b.json', 'c.json'):
            (base / name).write_bytes(random_baseline(self.label_rng, found, self.mode))
        rng = self.label_rng
        for name in self.tree:
            if rng.random() < 0.04:
                (base / name).unlink()
            elif rng.random() < 0.06:
                lines = (base / name).read_bytes().split(b'\n')
                lines = lines[:rng.randrange(len(lines) + 1)] if rng.random() < 0.5 else [b'', *lines]
                (base / name).write_bytes(b'\n'.join(lines))
        if self.readonly:
            (base / 'b.json').chmod(0o444)


# Running

# A terminal drops what doesn't fit in its queue: 4,096 characters on Linux, 1,024 on macOS.
TYPE_AHEAD = 900 if MAC else 3000


END = b'<the end>'


def lead(slave: int, status: int, leave: int) -> None:
    """In a new process: starts a session on the terminal, and goes on in a child of it. The leader stays until
    `leave` closes, like a shell. Without one, macOS drops output that nobody has read when the program ends."""
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
    child = os.fork()
    if not child:
        return
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    os.dup2(status, 0)
    os.dup2(leave, 1)
    os.closerange(2, 1024)
    os.write(0, b'%d' % os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]))
    os.read(1, 1)
    os._exit(0)


def run(command: list, case: Case, cwd: Path) -> dict:
    ways = case.way
    texts = {'out': b'', 'err': b''}
    if ways == 'pipe' or ways == 'merged':
        done = subprocess.run(command, cwd=cwd, env=case.env, input=case.answers, stdout=subprocess.PIPE, timeout=60,
                              stderr=subprocess.PIPE if ways == 'pipe' else subprocess.STDOUT)
        return {'status': done.returncode, 'stdout': done.stdout, 'stderr': done.stderr or b''}

    master, slave = pty.openpty()
    keys = case.answers
    paced = ways == 'ctrl-c'
    if ways != 'pty-out' and not paced:
        # Typed ahead, so that the echo always comes first. The last ones end the input.
        typed = keys[:TYPE_AHEAD] + b'\n'
        os.write(master, typed + b'\x04' * 4)
        while texts['out'].count(b'\n') < typed.count(b'\n') + typed.count(b'\r'):
            if not select.select([master], [], [], 20)[0]:
                raise TimeoutError(f'the terminal lost some of {len(typed)} characters typed ahead')
            texts['out'] += os.read(master, 65536)
    error = slave if ways in ('pty-merged', 'ctrl-c') else subprocess.PIPE
    status, status_end = os.pipe()
    leave_end, leave = os.pipe()
    process = subprocess.Popen(
        command, cwd=cwd, env=case.env, stdin=subprocess.PIPE if ways == 'pty-out' else slave,
        stdout=subprocess.PIPE if ways == 'pty-in' else slave, stderr=error, start_new_session=True,
        preexec_fn=lambda: lead(slave, status_end, leave_end),
    )
    os.close(status_end)
    os.close(leave_end)
    if ways == 'pty-out':
        try:
            process.stdin.write(keys)
            process.stdin.close()
        except BrokenPipeError:
            pass
    pending = [line for line in re.split(rb'[\r\n]+', keys) if b'\0' not in line][:4] if paced else []
    streams = {master: 'out', status: 'status'}
    texts['status'] = b''
    if process.stdout:
        streams[process.stdout.fileno()] = 'out'
    if process.stderr:
        streams[process.stderr.fileno()] = 'err'
    screen = b''
    asked, deadline = 0, time.time() + 60
    while streams:
        ready, _, _ = select.select(list(streams), [], [], 1)
        if time.time() > deadline:
            os.killpg(process.pid, signal.SIGKILL)
            raise TimeoutError(command)
        for fd in ready:
            data = os.read(fd, 65536)
            texts[streams[fd]] += data
            if fd == master:
                screen += data
            if fd == status:
                # It has ended. What it wrote to the terminal comes before this.
                os.write(slave, END)
            if not data or fd == status or screen.endswith(END) and fd == master:
                del streams[fd]
        if paced and texts['out'].count(b'(q)uit: ') > asked and master in streams:
            asked = texts['out'].count(b'(q)uit: ')
            if pending:
                os.write(master, pending.pop(0) + b'\n')
            else:
                # The reference misses a Ctrl-C between its prompt and its `read`.
                time.sleep(0.1)
                os.write(master, b'\x03')
    for fd in (leave, status, slave):
        os.close(fd)
    process.wait(timeout=60)
    os.close(master)
    return {'status': int(texts['status']), 'stdout': texts['out'].replace(END, b''), 'stderr': texts['err']}


def snapshot(base: Path) -> dict:
    return {
        str(path.relative_to(base)): (oct(path.stat().st_mode), STAMP.sub(rb'\1\2', path.read_bytes()))
        for path in sorted(base.rglob('*')) if path.is_file()
    }


def outcome(command: list, case: Case, base: Path) -> dict:
    before = snapshot(base)
    result = run([*command, *case.args, *case.files], case, base)
    result['files'] = {name: data for name, data in snapshot(base).items() if before.get(name) != data}
    return result


def normalise(case: Case, want: dict, got: dict) -> str:
    """Forgets what may differ after a crash, and names the kind of ending."""
    trace = b'Traceback (most recent call last)'
    crashed = trace in want['stderr'] or trace in want['stdout']
    if got['status'] == 70:
        return 'not ported'
    if not crashed:
        return 'ended' if want['status'] == 0 else f'status {want["status"]}'
    if trace in want['stderr']:
        want['stderr'] = b'crash'
        got['stderr'] = b'crash' if got['stderr'].strip() else b''
        return 'crashed'
    if want['status'] == -2:
        # The reference explains Ctrl-C with a traceback; the port just ends.
        want['stdout'] = want['stdout'][:want['stdout'].index(trace)]
        return 'interrupted'
    if case.way == 'merged':
        # Python writes the traceback before the rest of its buffer, so there is no clean cut.
        want['stdout'], got['stdout'] = b'', b''
        return 'crashed, output not compared'
    want['stdout'] = re.split(rb'\[initialize\]\tERROR|' + re.escape(trace), want['stdout'])[0]
    got['stdout'] = got['stdout'].split(b'crash: ')[0]
    return 'crashed'


def check(case: Case, reference: list, port: list, top: Path) -> tuple:
    base = top / str(case.number)
    try:
        want = outcome(reference, case, base / 'python/w')
        got = outcome(port, case, base / 'blood/w')
    except (subprocess.TimeoutExpired, TimeoutError) as error:
        return case, 'timeout', str(error), {}, {}
    ending = normalise(case, want, got)
    return case, ending, None, want, got


# Arithmetic and lowercase

def check_parts(probe: Path) -> bool:
    """Every ratio of up to 700 secrets, every character, and random words around a capital sigma."""
    most = 700
    want = ''.join(f'{round(part / whole, 4)}\n' for whole in range(1, most + 1) for part in range(1, whole + 1))
    ratios = subprocess.run([probe, 'ratio', str(most)], capture_output=True, text=True, check=True).stdout
    rng = random.Random(7)
    words = [chr(code) for code in range(0x110000) if not 0xd800 <= code < 0xe000 and chr(code) not in '\n\r']
    letters = ['\u03a3', '\u03a3', 'A', 'b', ' ', '.', "'", '\u0130', '\u0301', '\u02b0', '\u00aa', '\u4e00', '1', ':', '\u1f88']
    words += [''.join(rng.choices(letters, k=rng.randrange(1, 9))) for _ in range(200_000)]
    path = CACHE / f'audit-lower-{PROFILE}.txt'
    path.write_text(''.join(f'A{c}\u03a3{c}B\n{c}\u03a3{c}\n' if len(c) == 1 else c + '\n' for c in words), newline='\n')
    lines = path.read_bytes().decode().split('\n')[:-1]
    lowered = subprocess.run([probe, 'lower', path], capture_output=True, check=True).stdout.decode().split('\n')[:-1]
    bad = [i for i, line in enumerate(lines) if lowered[i:i + 1] != [line.lower()]]
    for i in bad[:5]:
        print(f'FAIL lower {ascii(lines[i])}: python {ascii(lines[i].lower())}, blood {ascii(lowered[i:i + 1])}')
    print(f'ratios: {most * (most + 1) // 2}, {"0" if ratios == want else "some"} wrong')
    print(f'lowercase: {len(lines)} lines, {len(bad)} wrong')
    return ratios == want and not bad


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--cases', type=int, default=2000)
    parser.add_argument('--first', type=int, default=0, help='number of the first case, to run one again')
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--jobs', type=int, default=8)
    parser.add_argument('--detectors', default='fake')
    args = parser.parse_args()
    check_reference()
    (CACHE / 'home').mkdir(parents=True, exist_ok=True)
    os.environ.update(environment(0) | {'PATH': os.environ['PATH'], 'HOME': os.environ['HOME']})
    real = args.detectors != 'fake'
    port = [str(build(args.detectors)), PROFILE]
    if real:
        reference = [str(reference_bin(PROFILE, 'detect-secrets')), 'audit']
    else:
        reference = [sys.executable, str(ROOT / 'tools/audit_fakes/fakes.py'), 'audit']
        fakes.install()
    # No `-n` means verification is off here too: a new `Settings` lacks that filter.
    settings.get_settings().configure_plugins([{'name': name} for name in TYPES.values()])

    parts = check_parts(port[0])
    top = Path(tempfile.mkdtemp(prefix='audit-gate-'))
    cases = [Case(n, args.seed, real) for n in range(args.first, args.first + args.cases)]
    endings, modes, asked, saved, wrong = Counter(), Counter(), 0, 0, 0

    def jobs():
        with ThreadPoolExecutor(args.jobs) as pool:
            for start in range(0, len(cases), 200):
                part = cases[start:start + 200]
                for case in part:
                    base = top / str(case.number)
                    case.lay_out(base / 'python/w')
                    shutil.copytree(base / 'python', base / 'blood')
                yield from pool.map(lambda case: check(case, reference, port, top), part)

    for case, ending, trouble, want, got in jobs():
        endings[ending] += 1
        modes[f'{case.mode} {case.way}'] += 1
        both = want.get('stdout', b'') + want.get('stderr', b'')
        asked += both.count(b'(q)uit: ')
        saved += bool(want.get('files'))
        if ending == 'not ported' or (want == got and not trouble):
            shutil.rmtree(top / str(case.number))
            continue
        wrong += 1
        if wrong <= 5:
            print(f'FAIL case {case.number} {case.mode} {case.way} {case.args} {case.files} in {top}/{case.number}: {trouble or ending}')
            for part in want:
                if want[part] != got[part]:
                    a, b = str(want[part]), str(got[part])
                    at = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
                    at = max(at - 120, 0)
                    print(f'  {part}\n    python {a[at:at + 300]}\n    blood  {b[at:at + 300]}')
    print(f'{PROFILE}, detectors: {args.detectors}. {len(cases)} runs, {wrong} wrong')
    print(f'  {asked} questions asked, {saved} baselines saved')
    print('  ' + ', '.join(f'{n} {name}' for name, n in endings.most_common()))
    print('  ' + ', '.join(f'{n} {name}' for name, n in sorted(modes.items())))
    if not wrong:
        shutil.rmtree(top)
    return 1 if wrong or not parts else 0


if __name__ == '__main__':
    sys.exit(main())
