#!/usr/bin/env python3
"""Compare whole runs of both programs with the reference on random trees and command lines.

    tools/fuzz.py --cases 5000 --seed 1       random cases; --minutes 30 stops by the clock instead
    tools/fuzz.py --replay FILE               run one case again and show both sides; - reads stdin
    tools/fuzz.py --upstream                  the inputs of upstream's own tests, see upstream_inputs.py

`fuzz_make.py` makes the cases and explains their format. Each side gets its own copy of the tree. After
every run this compares exit status, stdout, stderr and all files, links and modes. Ignored are what
docs/PARITY.md allows: times, traceback text, the order of files in logs, and what depends on Python's
hash seed. A difference counts only if no answer of 24 seeds matches. It is then shrunk, checked with the
real program, and written to .cache/fuzz/found.

Custom plugins and filters come from `python_samples`. They record every call they get, and that is compared too.

A run that ends with status 70 is counted apart, with its reason, and ends its case. Before the first run,
`verify_jail.py` cuts this program and all it starts off from the network, and both sides use a closed proxy.
So no secret can leave the machine, even in runs without `-n`.
"""
import argparse
import collections
import hashlib
import itertools
import json
import multiprocessing
import os
import random
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

from refenv import ROOT

if Path(sys.prefix) != Path(ROOT / '.venv-extras'):
    # The case maker reads the patterns of the reference's plugins.
    python = str(ROOT / '.venv-extras/bin/python')
    os.execv(python, [python, *sys.argv])

import parity
import upstream_inputs
import verify_jail
from fuzz_make import as_text
from fuzz_make import edit
from fuzz_make import HOOK
from fuzz_make import MAIN
from fuzz_make import Maker
from fuzz_make import Material
from refenv import BUILD
from refenv import CACHE
from refenv import REF
from refenv import check_reference
from refenv import reference_bin
from refenv import SYSTEM_PYTHON

HOME = CACHE / 'fuzz'
SAMPLES = ROOT / 'tools/python_samples'
SEEDS = 24
# Under load the real program lost output in up to one run of six.
REAL_TRIES = 10
TIMEOUT = 25
NOW = r'\g<1>2026-01-01T00:00:00Z\2'
SIDES = ('ref', 'port')
INVALID = '\tInvalid filter: '
ONE_CORE = re.compile(r'^(?:-v+ )?(?:-c ?1|--cores[= ]1) ')
OPTIONS = (
    '--verbose', '--version', '--cores', '--help', '--string', '--only-allowlisted', '--all-files', '--force-use-all-plugins', '--slim',
    '--baseline', '--list-all-plugins', '--base64-limit', '--hex-limit', '--disable-plugin', '--no-verify', '--only-verified',
    '--exclude-lines', '--exclude-files', '--exclude-secrets', '--word-list', '--gibberish-model', '--gibberish-limit', '--disable-filter',
    '--json', '--diff', '--stats', '--report', '--only-real', '--only-false', '--plugin', '--filter',
)
SHORT = {'v': '--verbose', 'c': '--cores', 'C': '-C', 'n': '--no-verify', 'h': '--help', 'p': '--plugin', 'f': '--filter'}
TYPE = re.compile(r'"type": "([^"]*)"|Secret Type: (?:\x1b\[\d+m)?([^\n\x1b]*)')


def raw(text: str) -> bytes:
    return text.encode('utf-8', 'surrogateescape')


def environment() -> dict:
    # With most `GIT_` variables set, the port leaves everything to git. `GUARDED` puts some back for some cases.
    return {k: v for k, v in parity.environment(0).items() if not k.startswith('GIT_')}


GUARDED = {'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CEILING_DIRECTORIES': '/dev/shm:' + tempfile.gettempdir()}
# For git itself. Without sample hooks, which `--all-files` would scan every time, and always the same commits.
MAKING = {
    'GIT_TEMPLATE_DIR': '/nonexistent', 'GIT_AUTHOR_DATE': '2026-01-01T00:00:00Z', 'GIT_COMMITTER_DATE': '2026-01-01T00:00:00Z',
    'GIT_AUTHOR_NAME': 'x', 'GIT_AUTHOR_EMAIL': 'x@x', 'GIT_COMMITTER_NAME': 'x', 'GIT_COMMITTER_EMAIL': 'x@x',
}
JAILED = False


def enter_jail() -> None:
    """From here on, neither this process nor any it starts can reach the network."""
    global JAILED
    verify_jail.self_test()
    verify_jail.allow_only(9)    # `parity.BLOCKED`, where nothing listens.
    JAILED = True


class Server:
    """`fuzz_server.py` with one hash seed."""

    def __init__(self, profile: str, seed: int, env: dict) -> None:
        ask, self.ask = os.pipe()
        self.answer, answer = os.pipe()
        self.process = subprocess.Popen(
            [str(ROOT / f'.venv-{profile}/bin/python'), str(ROOT / 'tools/fuzz_server.py'), str(ask), str(answer)],
            pass_fds=(ask, answer), env={**env, 'PYTHONHASHSEED': str(seed)}, stdin=subprocess.DEVNULL,
        )
        os.close(ask)
        os.close(answer)
        self.answers = os.fdopen(self.answer, 'r')

    def run(self, job: dict) -> int:
        os.write(self.ask, (json.dumps(job) + '\n').encode())
        return int(self.answers.readline())

    def close(self) -> None:
        os.close(self.ask)
        self.answers.close()
        self.process.wait()


class Unsafe(Exception):
    pass


class Box:
    """Runs cases in a private folder."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.servers = {}
        self.active = ''
        self.guarded = False
        folder.mkdir(parents=True, exist_ok=True)
        self.samples, self.trace = folder / 'samples', folder / 'trace'
        shutil.copytree(SAMPLES, self.samples, ignore=shutil.ignore_patterns('__pycache__'))
        # Without third-party packages, so the port can't lean on any.
        (folder / 'python').write_text(f'#!/bin/sh\nexec {SYSTEM_PYTHON} -S "$@"\n')
        (folder / 'python').chmod(0o755)

    def environment(self) -> dict:
        return {
            **environment(), **(GUARDED if self.guarded else {}), 'HOME': str(self.folder / 'home'), 'PYTHONPATH': str(self.samples),
            'DS_TRACE': str(self.trace), 'PYTHONDONTWRITEBYTECODE': '1', 'DETECT_SECRETS_PYTHON': str(self.folder / 'python'),
        }

    def fill(self, text: str, root) -> str:
        return text.replace('{cwd}', str(root)).replace('{samples}', str(self.samples))

    def close(self) -> None:
        for server in self.servers.values():
            server.close()
        shutil.rmtree(self.folder, ignore_errors=True)

    def root(self, side: str) -> Path:
        """The tree of `side`. Both sides use the same path, because it ends up in links and in git."""
        if side != self.active:
            if self.active:
                os.rename(self.folder / 'w', self.folder / f'{self.active}.tree')
            if (self.folder / f'{side}.tree').exists():
                os.rename(self.folder / f'{side}.tree', self.folder / 'w')
            self.active = side
        return self.folder / 'w'

    def reset(self, sides: tuple, guarded: bool) -> None:
        self.guarded = guarded
        shutil.rmtree(self.folder / 'home', ignore_errors=True)
        (self.folder / 'home').mkdir()
        for side in sides:
            shutil.rmtree(self.root(side), ignore_errors=True)
            self.root(side).mkdir()

    # Runs

    def execute(self, side: str, profile: str, name: str, args: list, stdin: str, seed: int = 0, real: bool = False,
                every: bool = False, unverified: bool = False) -> dict:
        """What one run does. `unverified` is for the reference: its plugins verify nothing."""
        if not JAILED:
            raise Unsafe('no program may run outside the jail')
        root = str(self.root(side))
        args = [self.fill(a, root) for a in args]
        env = {**self.environment(), 'PYTHONHASHSEED': str(seed)}
        custom = self.names_custom_code(args, root)
        self.trace.write_bytes(b'')
        paths = {key: str(self.folder / f'{side}.{key}') for key in ('stdin', 'stdout', 'stderr')}
        for key, path in paths.items():
            Path(path).write_bytes(raw(stdin) if key == 'stdin' else b'')
        if side == 'ref' and not real:
            if (profile, seed) not in self.servers:
                self.servers[profile, seed] = Server(profile, seed, self.environment())
            status = self.servers[profile, seed].run({
                'cwd': root, 'name': name, 'program': str(reference_bin(profile, name)), 'args': args, 'timeout': TIMEOUT, 'every': every, 'unverified': unverified, 'env': env, **paths,
            })
        else:
            program = reference_bin(profile, name) if side == 'ref' else BUILD / profile / name
            with open(paths['stdin'], 'rb') as a, open(paths['stdout'], 'wb') as b, open(paths['stderr'], 'wb') as c:
                child = subprocess.Popen([str(program), *map(raw, args)], cwd=root, stdin=a, stdout=b, stderr=c, start_new_session=True, env=env)
                try:
                    status = child.wait(TIMEOUT)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait()
                    status = -signal.SIGALRM
        out, err = (self.text(side, Path(paths[key]).read_bytes()) for key in ('stdout', 'stderr'))
        crashed = parity.TRACEBACK.decode() in err
        # The exception, or what the port says, before the lines are sorted.
        raised = parity.exception(err) if crashed else err if side == 'port' and status == 1 else ''
        about = {'raised': raised, 'worker': parity.failed_in_worker(err), 'names custom code': custom, 'unverified': False}
        if side == 'ref' and name == MAIN and not unverified and crashed_verifying_in_audit(err):
            # The port's audit verifies nothing, so it goes on. See "Allowed differences" in docs/PARITY.md.
            return {**self.execute(side, profile, name, args, stdin, seed, every=every, unverified=True), 'unverified': True}
        calls = self.text(side, self.trace.read_bytes())
        # In scans with several processes the order of the calls is chance.
        ordered = name == HOOK or ONE_CORE.search(' '.join(args)) or any(a.startswith('--string') for a in args)
        if not ordered:
            # Every process logs these, and the programs start different numbers of them.
            lines = err.splitlines(keepends=True)
            err = ''.join(sorted({l for l in lines if INVALID in l}) + [l for l in lines if INVALID not in l])
        if name == MAIN:
            # Python runs custom code, and a filter that doesn't exist, in several processes that mix their lines.
            err = parity.unordered(err, 'lines' if not ordered and (calls or custom or INVALID in err) else 'files')
        return {'status': status, 'stdout': out, 'stderr': parity.CRASH if crashed else err, 'files': self.snapshot(side),
                'calls': calls if ordered else '', 'custom': bool(calls), **about}

    def names_custom_code(self, args: list, root: str) -> bool:
        """Whether an option or a baseline names a filter or plugin that isn't built in. Not all of them record calls."""
        for option in args:
            if re.match(r'-[pf]|--(p|fi)', option):
                return True
            path = os.path.join(root, option.split('=', 1)[-1] if option.startswith('-') else option)
            # What this can't read, the programs can't either.
            if os.path.isfile(path) and os.access(path, os.R_OK) and re.search(rb'"path": "(?!detect_secrets\.)', Path(path).read_bytes()):
                return True
        return False

    def text(self, side: str, data: bytes) -> str:
        # The names of these depend on when the files were written. With `-C`, the log can lack their first letters.
        data = re.sub(rb'dex\.[0-9a-f]{40}', b'dex.#', data)
        return parity.TIMESTAMP.sub(NOW, as_text(data).replace(str(self.root(side)), '{cwd}').replace(str(self.samples), '{samples}'))

    def snapshot(self, side: str) -> dict:
        found, root = {}, str(self.root(side))
        for folder, folders, names in os.walk(root):
            folders[:] = [f for f in folders if f not in ('.git',)]
            for name in names + [f for f in folders if os.path.islink(os.path.join(folder, f))]:
                path = os.path.join(folder, name)
                short = path[len(root) + 1:]
                if os.path.islink(path):
                    found[short] = 'link to ' + os.readlink(path).replace(root, '{cwd}')
                else:
                    mode = os.stat(path).st_mode & 0o777
                    if not mode:
                        found[short] = 'unreadable'
                        continue
                    data = Path(path).read_bytes()
                    if b'"generated_at": "' in data:
                        # The time would end up in git, and differ.
                        fixed = raw(parity.TIMESTAMP.sub(NOW, as_text(data)))
                        if fixed != data and mode & 0o200:
                            Path(path).write_bytes(fixed)
                    found[short] = f'{mode:o} ' + self.text(side, data)
        return found

    # Steps

    def prepare(self, side: str, step: list, profile: str) -> None:
        op, *rest = step
        root = self.root(side)
        path = os.path.join(root, rest[0]) if op not in ('git', 'home', 'index') else str(root / 'x')
        parent = os.path.realpath(os.path.dirname(path)) if op in ('link', 'rm') else os.path.realpath(path)
        if op != 'git' and not f'{parent}/'.startswith(f'{root}/') or op == 'chmod' and not os.path.isfile(path):
            return    # A link led out of the tree.
        try:
            if op == 'write':
                os.makedirs(os.path.dirname(path), exist_ok=True)
                Path(path).write_bytes(raw(self.fill(rest[1], '{cwd}')))
            elif op == 'mkdir':
                os.makedirs(path, exist_ok=True)
            elif op == 'link':
                os.makedirs(os.path.dirname(path), exist_ok=True)
                os.symlink(rest[1].replace('{cwd}', str(root)), path)
            elif op == 'rm':
                os.unlink(path)
            elif op == 'chmod':
                os.chmod(path, rest[1])
            elif op == 'prepend':
                Path(path).write_bytes(raw(rest[1]) + Path(path).read_bytes())
            elif op == 'edit':
                Path(path).write_bytes(raw(self.fill(edit(as_text(Path(path).read_bytes()), rest[1]), '{cwd}')))
            elif op == 'home':
                (self.folder / 'home' / rest[0]).write_text(rest[1])
            elif op == 'index':
                index = Path(root, '.git/index')
                index.write_bytes(damaged(timeless(index.read_bytes()), rest[0], rest[1]))
            elif op == 'copy':
                shutil.copytree(REF / rest[0], path, dirs_exist_ok=True, ignore=shutil.ignore_patterns('__pycache__', '.git'))
            elif op == 'git':
                subprocess.run(['git', *rest], cwd=root, env={**self.environment(), **MAKING}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            pass    # The step makes no sense here, on either side.

    def make(self, side: str, step: list, profile: str) -> None:
        made = self.execute('ref', profile, MAIN, step[2], '')['stdout']
        for each in SIDES if side == 'both' else (side,):
            # Running the reference fixed the times in its tree, so the other tree needs that too.
            self.snapshot(each)
            self.prepare(each, ['write', step[1], self.fill(made, self.root(each))], profile)

    def save(self, side: str, step: list, got: dict) -> None:
        if step[4]:
            self.prepare(side, ['write', step[4], self.fill(got['stdout'], self.root(side))], '')

    def play(self, case: dict) -> tuple:
        """(verdict, step number, reference's outcome, port's outcome), up to the first run that isn't the same."""
        self.reset(SIDES, case.get('guarded', False))
        profile, seen = case['profile'], []
        for at, step in enumerate(case['steps']):
            if step[0] == 'make':
                self.make('both', step, profile)
            elif step[0] != 'run':
                for side in SIDES:
                    self.prepare(side, step, profile)
            else:
                want = self.execute('ref', profile, *step[1:4])
                got = self.execute('port', profile, *step[1:4])
                seen.append((step, want))
                if got['status'] == parity.NOT_PORTED:
                    return 'refused', at, want, got, seen
                if want['status'] == -signal.SIGALRM:
                    return 'timeout', at, want, got, seen
                if not same(want, got):
                    if self.other_seeds(case, at, step, want, got):
                        # The files may differ from here on, although both are right.
                        return 'by seed', at, want, got, seen
                    return 'WRONG', at, want, got, seen
                for side, outcome in (('ref', want), ('port', got)):
                    self.save(side, step, outcome)
        return 'same', None, None, None, seen

    def reach(self, case: dict, at: int, seed: int, real: bool, every: bool = False) -> dict:
        """What the reference does in step `at`."""
        self.reset(('ref',), case.get('guarded', False))
        for step in case['steps'][:at + 1]:
            if step[0] == 'make':
                self.make('ref', step, case['profile'])
            elif step[0] != 'run':
                self.prepare('ref', step, case['profile'])
            else:
                outcome = self.execute('ref', case['profile'], *step[1:4], seed=seed, real=real, every=every)
                self.save('ref', step, outcome)
        return outcome

    def other_seeds(self, case: dict, at: int, step: list, want: dict, got: dict) -> bool:
        """Whether the reference gives the port's answer under some other hash seed."""
        if any(a.startswith('--string') for a in step[2]) and parts(want, got) == ('stdout',):
            # A row shows whichever of a plugin's findings comes last in a set.
            rows = self.reach(case, at, 0, False, True)['stdout'].split('\n')
            mine = got['stdout'].split('\n')
            return len(rows) == len(mine) and all(line in row.split('\x1f') for line, row in zip(mine, rows))
        for seed in range(1, SEEDS):
            outcome = self.reach(case, at, seed, False)
            if same(outcome, got):
                return True
            # Few seeds show whether the answer depends on them at all: it names one filter or another.
            if seed == 6 and '-v' not in ' '.join(step[2]):
                return False
        return False


def timeless(index: bytes) -> bytes:
    """A git index without what the file system adds to each entry: times, device, inode, owner and size.

    Git can print bytes of a damaged index, and these would be chance. Git takes such an entry as one it has
    to look at again. An index that can't be parsed was damaged before, without times, and stays as it is.
    """
    version, count = struct.unpack('>II', index[4:12]) if index[:4] == b'DIRC' and len(index) > 32 else (0, 0)
    out, at = bytearray(index), 12
    for _ in range(count if version in (2, 3, 4) else 0):
        flags = int.from_bytes(index[at + 60:at + 62], 'big')
        name = at + (64 if flags & 0x4000 else 62)
        if version == 4:
            while name < len(index) and index[name] & 0x80:
                name += 1
            name += 1
        end = index.find(b'\0', name, len(index) - 20)
        if end < 0:
            return index
        out[at:at + 24] = bytes(24)         # Both times, device and inode, but not the mode.
        out[at + 28:at + 40] = bytes(12)    # Owner, group and size.
        at = end + 1 if version == 4 else at + (end - at + 8) // 8 * 8
    if at > 12 and any(index[-20:]):
        out[-20:] = hashlib.sha1(out[:-20]).digest()
    return bytes(out)


def damaged(index: bytes, how: str, at: int) -> bytes:
    at %= max(1, len(index))
    if how == 'cut':
        return index[:at]
    if how == 'flip':
        return index[:at] + bytes([index[at] ^ 1]) + index[at + 1:] if index else index
    return b''


def crashed_verifying_in_audit(log: str) -> bool:
    """Whether the exception that ended the original came out of a plugin's `verify` that an audit called."""
    frames = log.rpartition(parity.TRACEBACK.decode())[2]
    audit = re.search(r'/detect_secrets/audit/common\.py", line \d+, in get_raw_secrets_from_file\n', frames)
    return bool(audit and re.search(r'/detect_secrets/plugins/\w+\.py", line \d+, in verify\n', frames[audit.end():]))


def in_any_order(calls: str) -> str:
    """Upstream keeps the secrets of a line in a set, so their order depends on the hash seed."""
    out = []
    for about_secret, group in itertools.groupby(calls.splitlines(), lambda call: '"secret": ' in call):
        out += sorted(group) if about_secret else group
    return '\n'.join(out)


# What an outcome says about itself.
NOT_COMPARED = {'custom': False, 'raised': '', 'unverified': False, 'names custom code': False, 'worker': False}


def begins(calls: str, others: str) -> bool:
    """Whether `calls` starts with `others`, apart from the order of a line's secrets."""
    if calls.startswith(others):
        return True
    return in_any_order(calls).startswith(in_any_order(others))


def leveled(want: dict, got: dict) -> tuple:
    """Both without what may differ."""
    want, got = ({**outcome, **NOT_COMPARED} for outcome in (want, got))
    if want['stderr'] == parity.CRASH and got['stderr']:
        got['stderr'] = parity.CRASH
        # The original's worker goes on to other files until it is stopped.
        if begins(want['calls'], got['calls']):
            want['calls'] = got['calls']
    if want['calls'] != got['calls']:
        want['calls'], got['calls'] = in_any_order(want['calls']), in_any_order(got['calls'])
    return want, got


def same(want: dict, got: dict) -> bool:
    want, got = leveled(want, got)
    return want == got


def parts(want: dict, got: dict) -> tuple:
    """What differs."""
    if not want or not got:
        return ()
    want, got = leveled(want, got)
    return tuple(p for p in ('status', 'stdout', 'stderr', 'files', 'calls') if want[p] != got[p])


# Shrinking

class Shrinker:
    """Makes a case smaller while the same parts still differ."""

    def __init__(self, box: Box, case: dict, budget: float) -> None:
        self.box, self.until, self.tries = box, time.monotonic() + budget, 0
        self.case = case
        _, at, want, got, _ = box.play(case)
        self.kind = parts(want, got) if want else ()
        if not want:
            return
        case = {**case, 'steps': case['steps'][:at + 1]}
        self.case = case if self.fails(case) else self.case

    def fails(self, case: dict) -> bool:
        if time.monotonic() > self.until:
            return False
        self.tries += 1
        try:
            verdict, at, want, got, _ = self.box.play(case)
        except Unsafe:
            return False
        return verdict == 'WRONG' and set(parts(want, got)) == set(self.kind)

    def attempt(self, steps: list) -> bool:
        case = {**self.case, 'steps': steps}
        if steps != self.case['steps'] and self.fails(case):
            self.case = case
            return True
        return False

    def replace(self, at: int, step: list) -> bool:
        steps = self.case['steps']
        return self.attempt([*steps[:at], step, *steps[at + 1:]])

    def thin(self, items: list, use) -> None:
        """Drops as many of `items` as it can; `use` tries what is left."""
        size = max(1, len(items) // 2)
        while size:
            at = 0
            while at < len(items):
                fewer = items[:at] + items[at + size:]
                if use(fewer):
                    items = fewer
                else:
                    at += size
            size //= 2

    def run(self) -> dict:
        before = None
        while before != self.case and time.monotonic() < self.until:
            before = self.case
            self.fix_made()
            self.thin(self.case['steps'][:-1], lambda some: self.attempt([*some, self.case['steps'][-1]]))
            for at in range(len(self.case['steps'])):
                step = self.case['steps'][at]
                if step[0] == 'run':
                    self.arguments(at, 2)
                    text = self.case['steps'][at][3]
                    self.thin(list(text), lambda some, at=at: self.replace(at, [*self.case['steps'][at][:3], ''.join(some), self.case['steps'][at][4]]))
                elif step[0] in ('write', 'prepend'):
                    self.content(at)
        return self.case

    def arguments(self, at: int, place: int) -> None:
        def use(args: list) -> bool:
            step = list(self.case['steps'][at])
            step[place] = args
            return self.replace(at, step)
        args = self.case['steps'][at][place]
        # An option and its value go together.
        for size in (2, 1):
            n = 0
            while n < len(args):
                if use(args[:n] + args[n + size:]):
                    args = self.case['steps'][at][place]
                else:
                    n += 1

    def content(self, at: int) -> None:
        step = self.case['steps'][at]

        def use(text: str) -> bool:
            return self.replace(at, [step[0], step[1], text])
        try:
            base = json.loads(step[2])
        except ValueError:
            base = None
        if isinstance(base, dict) and 'results' in base:
            self.baseline(base, use)
            return
        self.thin(re.split(r'(?<=\n)', step[2]), lambda some: use(''.join(some)))
        for sep in (r'(?<=[ ="\',:])', ''):
            text = self.case['steps'][at][2]
            if len(text) < 4000 or sep:
                self.thin(re.split(sep, text) if sep else list(text), lambda some: use(''.join(some)))

    def baseline(self, base: dict, use) -> None:
        def write() -> bool:
            return use(json.dumps(base, indent=1) + '\n')
        for key in list(base):
            kept = base.pop(key)
            if not write():
                base[key] = kept
        for key in ('plugins_used', 'filters_used'):
            if isinstance(base.get(key), list):
                def fewer(items: list, key: str = key) -> bool:
                    old, base[key] = base[key], items
                    if write():
                        return True
                    base[key] = old
                    return False
                self.thin(base[key], fewer)
        results = base.get('results')
        if isinstance(results, dict):
            for name in list(results):
                kept = results.pop(name)
                if not write():
                    results[name] = kept

                    def some(items: list, name: str = name) -> bool:
                        old, results[name] = results[name], items
                        if write():
                            return True
                        results[name] = old
                        return False
                    if isinstance(kept, list):
                        self.thin(kept, some)

    def fix_made(self) -> None:
        """Turns what the reference made into plain files, so they can shrink too."""
        for at, step in enumerate(self.case['steps']):
            if step[0] in ('make', 'edit') or step[0] == 'run' and at < len(self.case['steps']) - 1 and step[4]:
                self.box.play({**self.case, 'steps': self.case['steps'][:at + 1]})
                path = self.box.root('ref') / (step[4] if step[0] == 'run' else step[1])
                if path.is_file():
                    self.replace(at, ['write', str(path.relative_to(self.box.root('ref'))), self.box.text('ref', path.read_bytes())])


def describe(case: dict) -> str:
    out = [f"profile {case['profile']}"]
    for step in case['steps']:
        if step[0] == 'run':
            out.append(f'  $ {step[1]} {subprocess.list2cmdline(step[2])}' + (f'  < {step[3]!r}' if step[3] else ''))
        else:
            out.append(f'  {step[0]} ' + ' '.join(repr(s)[:600] for s in step[1:]))
    return '\n'.join(out)


def signature(want: dict, got: dict) -> str:
    """Roughly what kind of difference this is, to group them."""
    def plain(text: str) -> str:
        return re.sub(r'[0-9a-f]{8,}|\d+|"[^"]*"|`[^`]*`|\'[^\']*\'', '#', text)[:70]
    out = []
    for part in parts(want, got):
        if part == 'status':
            out.append(f"status {want['status']} -> {got['status']}")
        elif part == 'files':
            out.append('files')
        else:
            a, b = want[part].split('\n'), got[part].split('\n')
            n = next((n for n, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)) - 1)
            out.append(f'{part}: {plain(a[n])} -> {plain(b[n])}')
    return ' | '.join(out)


def reason(text: str) -> str:
    if "' can't be scanned: " in text:
        return text.strip().split("' can't be scanned: ")[-1][:110]
    text = text.strip().split('\n')[-1]
    return re.sub(r"'[^']*'|\"[^\"]*\"|: .*?(?=:|$)", ' …', text.split(': ', 1)[-1], count=2)[:110]


# Counting

class Count:
    def __init__(self) -> None:
        self.runs = 0
        self.runs_last = 0
        self.cases = 0
        self.refusals = {}      # an example of each
        self.by = {k: collections.Counter() for k in ('verdict', 'command', 'status', 'option', 'plugin', 'kind', 'refused', 'findings', 'about', 'server')}

    def add(self, verdict: str, got: dict, seen: list, case: dict, seed: str) -> None:
        self.cases += 1
        self.runs_last = len(seen)
        for step in case['steps']:
            if step[0] in ('write', 'link'):
                self.by['kind'][os.path.splitext(step[1])[1] or '(none)' if step[0] == 'write' else 'link'] += 1
        for n, (step, want) in enumerate(seen):
            self.runs += 1
            args = step[2]
            command = 'hook' if step[1] == HOOK else 'audit' if 'audit' in args else 'scan --string' if any(a.startswith('--string') for a in args) else 'scan'
            self.by['command'][command] += 1
            self.by['status'][f"{want['status']}{' crash' if want['stderr'] == parity.CRASH else ''}"] += 1
            last = n == len(seen) - 1
            self.by['verdict'][verdict if last else 'same'] += 1
            words = {w for step in case['steps'] if step[0] in ('git', 'index', 'home') for w in step[:2]} - {'git', 'init', 'add'}
            self.by['about'].update(
                (['audit that crashes verifying'] if want['unverified'] else []) + (['calls custom code'] if want['custom'] else []) + ([] if '-n' in args or command == 'audit' else ['without -n'])
                + (['GIT_ variables'] if case.get('guarded') else []) + (['git beyond add'] if words else []))
            for option in options(args):
                self.by['option'][option] += 1
            found = {a or b for a, b in TYPE.findall(want['stdout'])}
            if command == 'scan --string':
                found = {line.split(':')[0].strip() for line in want['stdout'].split('\n') if ': True' in line}
            for file in want['files'].values():
                if len(file) < 200_000 and '"plugins_used"' in file:
                    found |= {a for a, _ in TYPE.findall(file)}
            self.by['plugin'].update(found)
            self.by['findings']['with findings' if found else 'without'] += 1
        if verdict == 'refused':
            self.by['refused'][reason(got['stderr'])] += 1
            self.refusals[reason(got['stderr'])] = f"{seed}: {seen[-1][0][2]}: {got['stderr'].strip()[-300:]}"

    def merge(self, other: 'Count') -> None:
        self.runs += other.runs
        self.cases += other.cases
        self.refusals = {**other.refusals, **self.refusals}
        for key, counter in other.by.items():
            self.by[key].update(counter)

    def show(self) -> None:
        print(f'\n{self.cases} cases, {self.runs} compared runs')
        for title, counter in self.by.items():
            print(f'  {title}: ' + ', '.join(f'{k} {n}' for k, n in counter.most_common(60)))
        for why, example in self.refusals.items():
            print(f'  refused {why!r}, such as {example}')


def options(args: list) -> set:
    out = set()
    for word in args:
        if word.startswith('--'):
            name = word.split('=')[0]
            out |= {name} if name in OPTIONS else {o for o in OPTIONS if len(name) > 2 and o.startswith(name)} or set()
        elif re.fullmatch(r'-[a-zA-Z]+', word):
            out |= {SHORT[c] for c in word[1:] if c in SHORT}
    return out


# The loop

def real_program(box: Box, case: dict, at: int, expected: dict) -> tuple:
    """(whether the original as a real program does what its server did, what it did, what is expected).

    The real program can lose what custom code prints in its workers, so it gets several tries. The port's
    outcome is never compared here.
    """
    for _ in range(REAL_TRIES):
        outcome, wanted = box.reach(case, at, 0, True), expected
        if '[scan]\t' in wanted['stderr']:
            # The real program's worker processes mix their lines.
            wanted, outcome = ({**o, 'stderr': parity.unordered(o['stderr'], 'lines')} for o in (wanted, outcome))
        if same(wanted, outcome):
            return True, outcome, wanted
    return False, outcome, wanted


def hang_excused(box: Box, case: dict, seen: list, hung: dict, got: dict) -> bool:
    """Whether only the original is to blame for a run it didn't finish, the last one in `seen`.

    See `parity.HANG_TRIES`. When the case is played again, the original must finish, fail in a worker with
    status 1, and agree with the port in every run. What the port did while the original hung must agree with
    that: status, stdout, files and the calls of custom code. Its message must name that exception in full.
    And the original must have made the same calls before it hung, and changed the same files.
    """
    for _ in range(parity.HANG_TRIES):
        verdict, _, _, _, again = box.play(case)
        if verdict == 'timeout':
            continue
        if verdict != 'same':
            return False
        want = again[len(seen) - 1][1]
        return (
            want['worker'] and want['stderr'] == parity.CRASH and want['status'] == got['status'] == 1 and same(want, got)
            and hung['files'] == got['files'] and begins(hung['calls'], got['calls'])
            and parity.names(got['raised'], want['raised'], got['names custom code'])
        )
    return False


def one(box: Box, case: dict, seed: str, count: Count, shrunk: collections.Counter, args: argparse.Namespace) -> dict:
    """Plays a case. Returns a report if something is wrong."""
    verdict, at, want, got, seen = box.play(case)
    count.add(verdict, got, seen, case, seed)
    if seen and int(hashlib.sha1(seed.encode()).hexdigest(), 16) % args.check == 0 and verdict == 'same':
        # Does the server really do what the program does?
        runs = [n for n, step in enumerate(case['steps']) if step[0] == 'run']
        good, outcome, expected = real_program(box, case, runs[-1], seen[-1][1])
        count.by['server']['agrees' if good else 'DIFFERS'] += 1
        if not good:
            return {'seed': seed, 'signature': 'server: ' + signature(expected, outcome), 'case': case, 'want': outcome, 'got': expected}
    if verdict == 'timeout':
        if hang_excused(box, case, seen, want, got):
            count.by['verdict']['the original hung'] += 1
            return {}
        # Is it the case that takes this long, or was it chance?
        again = [box.play(case)[0] for _ in range(3)]
        return {'seed': seed, 'signature': f'the original timed out, the port ended with {got["status"]}; played again: {", ".join(again)}',
                'case': case, 'want': want, 'got': got}
    if verdict not in ('WRONG',):
        return {}
    kind = signature(want, got)
    shrunk[kind] += 1
    if shrunk[kind] > args.each:
        return {'seed': seed, 'signature': kind, 'skipped': True}
    shrinker = Shrinker(box, case, args.shrink)
    small = shrinker.run()
    verdict, at, want, got, _ = box.play(small)
    if verdict != 'WRONG':
        small = case
        verdict, at, want, got, _ = box.play(small)
    if verdict == 'WRONG':
        good, actual, _ = real_program(box, small, at, want) if '[scan]\t' not in want['stderr'] else (True, None, None)
        if not good:
            return {'seed': seed, 'signature': 'server: ' + signature(want, actual), 'case': small, 'want': actual, 'got': want}
    return {'seed': seed, 'signature': signature(want, got) if verdict == 'WRONG' else 'only once: ' + kind, 'case': small, 'want': want, 'got': got}


def worker(number: int, args: argparse.Namespace, queue, stop, folder: str) -> None:
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    material = Material(REF, parity.DJANGO, HOME)
    box = Box(Path(folder) / str(number))
    count, shrunk, last = Count(), collections.Counter(), time.monotonic()
    n = number
    while not stop.is_set() and (args.cases is None or n < args.cases):
        seed = f'{args.seed}/{n}'
        rng = random.Random(seed)
        try:
            case = Maker(rng, material, args.profile or rng.choice(('plain', 'extras'))).case()
            if args.only and not any(s[0] == 'run' and args.only in ' '.join(s[2]) for s in case['steps']):
                n += args.jobs
                continue
            report = one(box, case, seed, count, shrunk, args)
        except Exception:
            report = {'seed': seed, 'signature': 'fuzz.py failed', 'failure': traceback.format_exc()}
        n += args.jobs
        if report or time.monotonic() - last > 5:
            queue.put((count, report))
            count, last = Count(), time.monotonic()
    queue.put((count, {}))
    box.close()
    queue.put((None, {}))


def report_text(report: dict) -> str:
    out = [f"--- {report['seed']}  {report['signature']}", *([report['failure']] if 'failure' in report else [])]
    if 'case' in report:
        out.append(describe(report['case'])[:6000])
        want, got = report['want'], report['got']
        if want and got:
            changed = {k for k in {*want['files'], *got['files']} if want['files'].get(k) != got['files'].get(k)}
            slim = [{**o, 'files': {k: o['files'].get(k) for k in changed}} for o in (want, got)]
            for part in parts(want, got):
                out.append(parity.difference(*({**dict(status=0, stdout='', stderr='', files={}), ('stdout' if part == 'calls' else part): o[part]} for o in slim))[:2500])
    return '\n'.join(out)


def loop(args: argparse.Namespace) -> int:
    folder = tempfile.mkdtemp(prefix='ds-fuzz-', dir='/dev/shm' if os.path.isdir('/dev/shm') else None)
    Material(REF, parity.DJANGO, HOME)
    queue, stop = multiprocessing.Queue(), multiprocessing.Event()
    workers = [multiprocessing.Process(target=worker, args=(n, args, queue, stop, folder)) for n in range(args.jobs)]
    for each in workers:
        each.start()
    total, seen, last_new, alive, start = Count(), collections.Counter(), 0, args.jobs, time.monotonic()
    found = HOME / 'found'
    found.mkdir(parents=True, exist_ok=True)
    try:
        while alive:
            count, report = queue.get()
            if count is None:
                alive -= 1
                continue
            total.merge(count)
            if report:
                kind = report['signature']
                if not report.get('skipped') and not seen[kind]:
                    last_new = total.runs
                    path = found / f"{report['seed'].replace('/', '-')}.json"
                    path.write_text(json.dumps(report.get('case')))
                    print(report_text(report), f'\n  replay: tools/fuzz.py --replay {path.relative_to(ROOT)}', flush=True)
                seen[kind] += not report.get('skipped')
            if args.minutes and time.monotonic() - start > args.minutes * 60:
                stop.set()
    except KeyboardInterrupt:
        stop.set()
    finally:
        for each in workers:
            each.join(TIMEOUT)
        shutil.rmtree(folder, ignore_errors=True)
    total.show()
    print(f'\n{len(seen)} kinds of difference; {total.runs - last_new} runs since the last new one; {time.monotonic() - start:.0f} s, seed {args.seed}')
    return 1 if seen else 0


def upstream(args: argparse.Namespace) -> int:
    """Every input of upstream's tests, in both profiles."""
    tests = upstream_inputs.record(
        REF, ROOT / '.venv-extras/bin/python', HOME / 'upstream.json', {**environment(), 'PATH': os.environ['PATH']},
    )
    made, missing = upstream_inputs.cases(tests, REF)
    whole = {(profile, json.dumps(steps)) for each in made.values() for steps in each for profile in ('plain', 'extras')}
    cases = [{'profile': profile, 'steps': json.loads(steps)} for profile, steps in sorted(whole)]
    folder = tempfile.mkdtemp(prefix='ds-fuzz-', dir='/dev/shm' if os.path.isdir('/dev/shm') else None)
    total, seen = Count(), collections.Counter()
    with multiprocessing.Pool(args.jobs, upstream_start, (folder, args)) as pool:
        for count, reports in pool.imap_unordered(upstream_one, enumerate(cases)):
            total.merge(count)
            for report in reports:
                if not report.get('skipped') and not seen[report['signature']]:
                    print(report_text(report), flush=True)
                seen[report['signature']] += 1
    shutil.rmtree(folder, ignore_errors=True)
    total.show()
    print(f"\n{len(tests)} tests: {len(made)} as {len(cases)} cases, {len(missing)} can't be a run:")
    for why, number in collections.Counter(missing.values()).most_common():
        print(f'  {number:4} {why or "NO REASON KNOWN"}')
        names = collections.Counter(test.split('[')[0] for test, reason in missing.items() if reason == why)
        print(*(f'         {name}' + (f' ({n} times)' if n > 1 else '') for name, n in names.items()), sep='\n')
    print(f'{len(seen)} kinds of difference')
    return 1 if seen or '' in missing.values() else 0


def upstream_start(folder: str, args: argparse.Namespace) -> None:
    global BOX, ARGS
    BOX, ARGS = Box(Path(folder) / str(os.getpid())), args


def upstream_one(job: tuple) -> tuple:
    """One case. A run that isn't the same must not hide the ones after it, so those get another go."""
    number, case = job
    count, reports = Count(), []
    while any(step[0] == 'run' for step in case['steps']):
        report = one(BOX, case, f'upstream/{number}', count, collections.Counter(), ARGS)
        if report:
            reports.append(report)
        ends = [n for n, step in enumerate(case['steps']) if step[0] == 'run']
        done = count.runs_last
        if done >= len(ends):
            break
        case = {**case, 'steps': [step for n, step in enumerate(case['steps']) if n not in ends[:done]]}
    return count, reports


def replay(args: argparse.Namespace) -> int:
    case = json.loads(sys.stdin.read() if args.replay == '-' else Path(args.replay).read_text())
    box = Box(Path(tempfile.mkdtemp(prefix='ds-fuzz-')))
    try:
        verdict, at, want, got, _ = box.play(case)
        print(describe(case), '\n', verdict)
        if verdict == 'WRONG':
            print(report_text({'seed': 'replay', 'signature': signature(want, got), 'case': case, 'want': want, 'got': got}).split('\n', 1)[1])
        elif got:
            print(got['stderr'])
    finally:
        box.close()
    return 1 if verdict == 'WRONG' else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--seed', default='1')
    parser.add_argument('--cases', type=int)
    parser.add_argument('--minutes', type=float)
    parser.add_argument('--jobs', type=int, default=5, help='busy processes at a time, one core each')
    parser.add_argument('--profile', choices=['plain', 'extras'])
    parser.add_argument('--shrink', type=float, default=60, help='seconds to spend on making one case small')
    parser.add_argument('--each', type=int, default=2, help='cases to shrink per kind of difference and worker')
    parser.add_argument('--check', type=int, default=50, help='check one in N cases against the real program')
    parser.add_argument('--upstream', action='store_true')
    parser.add_argument('--replay', metavar='FILE')
    parser.add_argument('--only', metavar='TEXT', help='only cases with a command that contains this, such as --only=--diff')
    parser.add_argument('--no-build', action='store_true')
    args = parser.parse_args()
    if not args.minutes and args.cases is None:
        args.cases = 1000
    check_reference()
    (CACHE / 'home').mkdir(parents=True, exist_ok=True)
    HOME.mkdir(parents=True, exist_ok=True)
    # The port starts a thread per core it may use. This keeps it, too, within the limit.
    os.sched_setaffinity(0, sorted(os.sched_getaffinity(0))[:args.jobs])
    if not args.no_build:
        for profile, entries in parity.ENTRIES.items():
            for name, entry in entries.items():
                parity.build(entry, f'{profile}/{name}')
    enter_jail()
    return replay(args) if args.replay else upstream(args) if args.upstream else loop(args)


if __name__ == '__main__':
    sys.exit(main())
