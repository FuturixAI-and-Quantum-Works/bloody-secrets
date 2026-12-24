#!/usr/bin/env python3
"""Check the engine's file listing, reading of git's index, path rules and line splitting against the Python reference.

Run with the reference interpreter: .venv-extras/bin/python tools/engine_gate.py [--trees N] [--seed N]
"""
import argparse
import base64
import io
import multiprocessing
import os
import posixpath
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import traceback
from collections import Counter
from pathlib import Path

from refenv import build
from refenv import CACHE
from refenv import MAC
from refenv import REF
from refenv import check_reference

NAMES = [
    'a', 'b', 'c.py', 'd.env', 'with space', ' lead', 'trail ', 'caf\u00e9', '\u65e5\u672c', 'tab\tname', 'new\nline',
    'quo"te', 'back\\slash', '-dash', '.hidden', '..dots', '...', 'sep\u2028x', 'nel\u0085y', 'long' * 9, 'a.b', 'a-b', 'aa',
]
IDENTITY = {
    'GIT_AUTHOR_NAME': 'x', 'GIT_AUTHOR_EMAIL': 'x@x',
    'GIT_COMMITTER_NAME': 'x', 'GIT_COMMITTER_EMAIL': 'x@x',
}


def git(where: Path, *args: str) -> bool:
    return subprocess.run(
        ['git', '-c', 'protocol.file.allow=always', '-C', str(where), *args], capture_output=True,
    ).returncode == 0


def fill(rng: random.Random, top: Path, depth: int = 0) -> None:
    top.mkdir(exist_ok=True)
    for name in rng.sample(NAMES, rng.randint(1, 6)):
        path = top / name
        new = not os.path.lexists(path)
        if depth < 3 and rng.random() < 0.35 and (new or (path.is_dir() and not path.is_symlink())):
            fill(rng, path, depth + 1)
        elif new:
            path.write_text('x = 1\n')


def everything(top: Path):
    out = []
    for root, dirs, files in os.walk(top):
        dirs[:] = [d for d in dirs if d != '.git']
        out += [Path(root) / name for name in (*dirs, *files)]
    return out


def add_links(rng: random.Random, top: Path, outside: Path, count: int) -> None:
    for i in range(count):
        places = [p for p in [top, *everything(top)] if os.path.isdir(p) and not p.is_symlink()]
        where = rng.choice(places)
        target = rng.choice([*everything(top), top, outside, outside / 'a', Path('missing'), Path('/etc/passwd'),
                             Path('missing/../a'), Path('.'), Path('..'), Path(f'l{i}'), Path(f'l{i + 1}'),
                             top / '.git/HEAD', Path('a/../b'), Path('a//b/.')])
        if target.is_absolute() and rng.random() < 0.6:
            target = Path(os.path.relpath(target, where))
        link = where / f'l{i}'
        if not link.is_symlink():
            link.symlink_to(target)


def make_tree(rng: random.Random, base: Path) -> None:
    """A directory `base/top` that may be a repository, next to `base/outside`."""
    top, outside = base / 'top', base / 'outside'
    fill(rng, outside)
    fill(rng, top)
    add_links(rng, top, outside, rng.randint(0, 5))
    shape = rng.random()
    if shape < 0.1:
        return
    git(top, 'init', '-q')
    if rng.random() < 0.25:
        git(top, 'config', 'core.quotePath', 'false')
    if rng.random() < 0.3:
        (top / '.gitignore').write_text('a\n*.env\n')
    tracked = everything(top)
    for path in rng.sample(tracked, len(tracked) * 3 // 4):
        git(top, 'add', '--', os.path.relpath(path, top))
    if rng.random() < 0.7:
        git(top, 'commit', '-qm', 'x')
    # Change the work tree behind the index's back.
    for path in rng.sample(tracked, min(len(tracked), rng.randint(0, 3))):
        if path.is_symlink() or not path.exists():
            continue
        shutil.rmtree(path) if path.is_dir() else path.unlink()
        if rng.random() < 0.7:
            path.symlink_to(rng.choice([outside, outside / 'a', top / 'a', top / 'c.py', Path('b')]))
    fill(rng, top)
    add_links(rng, top, outside, rng.randint(0, 3))
    if rng.random() < 0.3:
        git(top, 'init', '-q', 'nested')
        fill(rng, top / 'nested')
        git(top / 'nested', 'add', '.')
    if rng.random() < 0.2:
        git(top, 'init', '-q', '--bare', 'bare.git')
    if rng.random() < 0.3 and git(outside, 'init', '-q'):
        git(outside, 'add', '.')
        git(outside, 'commit', '-qm', 'x')
        git(top, 'submodule', '--quiet', 'add', str(outside), 'module')
    if rng.random() < 0.3:
        git(top, 'worktree', 'add', '-q', '-f', '--detach', str(base / 'tree'))
    if rng.random() < 0.2:
        os.mkfifo(top / 'pipe')
    if rng.random() < 0.15:
        closed = top / 'closed'
        fill(rng, closed)
        git(top, 'add', 'closed')
        closed.chmod(rng.choice([0, 0o100, 0o400]))
    # File systems of a Mac only take names in UTF-8.
    if rng.random() < 0.1 and not MAC:
        Path(os.fsdecode(os.fsencode(top) + b'/bad\xff')).write_text('x')
        if rng.random() < 0.5:
            git(top, 'add', '.')


def make_loops(rng: random.Random, base: Path) -> None:
    """A small tree full of links to each other. Where they form a loop, the spelling of a path matters."""
    top, outside = base / 'top', base / 'outside'
    for folder in (top / 'a/b', outside / 'a'):
        folder.mkdir(parents=True)
        (folder / 'c.py').write_text('x')
    folders = [top, top / 'a', top / 'a/b', outside]
    links = [rng.choice(folders) / f'l{i}' for i in range(rng.randint(2, 6))]
    for link in links:
        target = rng.choice([*links, *links, *links, rng.choice(folders), top / 'a/b/c.py'])
        if rng.random() < 0.2:
            target = target / rng.choice(['..', 'b', 'l1', 'l2', '../l0', 'c.py'])
        text = str(target)
        if rng.random() < 0.6:
            text = os.path.relpath(target.parent, link.parent) + '/' + target.name
        link.symlink_to(rng.choice([text, text, './' + text if text[0] != '/' else text]))
    if rng.random() < 0.7:
        git(top, 'init', '-q')
        git(top, 'add', '.')


def places(base: Path):
    top = base / 'top'
    inner = [p for p in everything(top) if os.path.isdir(p) and os.access(p, os.X_OK | os.R_OK)]
    return top, inner


def pick_case(rng: random.Random, base: Path):
    top, inner = places(base)
    some = everything(top)
    cwd = rng.choice([top, top, top, base, *rng.sample(inner, min(2, len(inner))), top / '.git'])
    if not cwd.is_dir():
        cwd = top
    root = ''
    if rng.random() < 0.5:
        root = rng.choice([top, top, base, base / 'outside', base / 'tree', base / 'nope', *inner, *some])
        root = rng.choice([str(root), os.path.relpath(root, cwd), os.path.relpath(root, cwd) + '/', '.', '..'])
    paths = []
    for _ in range(rng.choice([1, 1, 1, 2, 3])):
        path = rng.choice([cwd, cwd, top, base, *some, base / 'outside', base / 'outside/a', cwd / 'nope'])
        spelled = rng.choice([os.path.relpath(path, cwd), str(path), './' + os.path.relpath(path, cwd),
                              os.path.relpath(path, cwd) + '/', '.', 'a/../' + os.path.relpath(path, cwd)])
        paths.append(spelled)
    if root and rng.random() < 0.6:
        paths = [root]
    if rng.random() < 0.02:
        paths.append('')
    paths = [p for p in paths if '\udcff' not in p] or ['.']
    if '\udcff' in root:
        root = ''
    return cwd, root, paths, rng.random() < 0.4


def reference_list(cwd: Path, root: str, paths, all_files: bool):
    """What the original yields, and what git wrote to standard error meanwhile."""
    from detect_secrets.core.scan import get_files_to_scan
    os.chdir(cwd)
    with tempfile.TemporaryFile() as log:
        saved = os.dup(2)
        os.dup2(log.fileno(), 2)
        try:
            names = sorted(get_files_to_scan(*paths, should_scan_all_files=all_files, root=root))
        except (UnicodeDecodeError, FileNotFoundError) as error:
            names = type(error).__name__
        finally:
            os.dup2(saved, 2)
            os.close(saved)
        log.seek(0)
        return names, log.read()


def check_listing(probe: Path, trees: int, rng: random.Random, only: Path = None, make=make_tree) -> bool:
    counts, bad = Counter(), 0

    def compare(cwd, root, paths, all_files):
        nonlocal bad
        want, want_log = reference_list(cwd, root, paths, all_files)
        for cores in ('1', '4'):
            run = subprocess.run(
                [probe, 'list', str(int(all_files)), cores, root, *paths], cwd=cwd, capture_output=True,
            )
            got = sorted(os.fsdecode(name) for name in run.stdout.split(b'\0')[:-1]) if not run.returncode else 'failed'
            counts['runs'] += 1
            if isinstance(want, str):
                counts['the original crashes'] += 1
                same = got == 'failed'
            elif all_files and b'not valid UTF-8' in run.stderr or any('\udcff' in name for name in want):
                # A known gap that must be loud, even if the original would not have listed the file.
                counts['a name is not UTF-8'] += 1
                same = got == 'failed'
            else:
                counts['files'] += len(want)
                counts['empty'] += not want
                extra = Counter(got) - Counter(want)
                if len(want) > 1 and extra and not any(os.path.isfile(cwd / name) for name in extra):
                    # Allowed: files nobody can reach, when there are at least two others.
                    counts['with unreachable files'] += 1
                    got = sorted((Counter(got) - extra).elements())
                same = got == want and run.stderr == want_log
            if not same:
                bad += 1
                if bad <= 5:
                    print(f'FAIL cwd={cwd} root={root!r} paths={paths} all={all_files} cores={cores}')
                    print('   status', run.returncode, 'stderr', run.stderr[:200], 'want', want_log[:200])
                    if not isinstance(want, str) and got != 'failed':
                        print('   missing', list((Counter(want) - Counter(got)).elements())[:8])
                        print('   extra  ', list((Counter(got) - Counter(want)).elements())[:8])
                    else:
                        print('   want', want if isinstance(want, str) else want[:8], 'got', got[:8])

    home = os.getcwd()
    if only:
        for root, paths in (('', ['.']), ('', ['django']), (str(only), [str(only)]), ('', ['README.rst'])):
            for all_files in (False, True):
                compare(only, root, paths, all_files)
        for cwd, paths in ((only / 'django', ['.']), (only / 'docs', ['..'])):
            compare(cwd, '', paths, False)
    for _ in range(trees):
        # Deep enough that `..` in a test stays inside, even from a link that leads up to `top`. Outside,
        # other processes change what there is to list.
        box = Path(tempfile.mkdtemp(prefix='engine-gate-')).resolve()
        base = box / '/'.join('xyz' * 6)
        base.mkdir(parents=True)
        make(rng, base)
        before = bad
        for _ in range(12):
            compare(*pick_case(rng, base))
        os.chdir(home)
        if bad > before and bad <= 5:
            print(f'   kept {base}')
            continue
        subprocess.run(['chmod', '-R', 'u+rwx', str(box)], check=True)
        shutil.rmtree(box)
    os.chdir(home)
    print(f'listing ({make.__name__}): {bad} wrong; ' + ', '.join(f'{n} {k}' for k, n in counts.items()))
    return not bad


def choose_filters(mode: str) -> None:
    """The original's settings for a mode of the probe's `scan`."""
    from detect_secrets.settings import get_plugins, get_settings, Settings
    from detect_secrets.core.plugins.util import get_mapping_from_secret_type_to_class
    from detect_secrets.core.scan import get_filters
    settings = get_settings()
    settings.clear()
    settings.configure_plugins([{'name': c.__name__} for c in get_mapping_from_secret_type_to_class().values()])
    first, *broken = mode.split('+')
    invalid = 'detect_secrets.filters.common.is_invalid_file'
    others = {} if first == 'bare' else {path: {} for path in Settings().filters if path != invalid}
    settings.filters = {invalid: {}, **others}
    for what in broken:
        settings.filters[f'detect_secrets.filters.regex.should_exclude_{what}'] = {'pattern': ['(']}
    get_filters.cache_clear()
    get_plugins()


def scan_one(name: str):
    """`SecretsCollection.scan_file`."""
    from detect_secrets.core.secrets_collection import SecretsCollection
    found = SecretsCollection()
    try:
        found.scan_file(name)
    except (ValueError, RecursionError, re.error) as error:
        return f'{type(error).__name__}: '
    return [(key, s.filename, s.type, str(s.line_number), s.secret_hash, s.secret_value) for key, s in found]


def make_troubles(top: Path) -> Path:
    """Files that crash the original, next to ones that only look like it."""
    def token(text: str) -> str:
        return base64.urlsafe_b64encode(text.encode()).decode().rstrip('=')

    git(top, 'init', '-q')
    for name, depth in (('deep', 12000), ('flat', 50)):
        nested = token('{"a":' + '[' * depth + ']' * depth + '}')
        (top / f'{name}.txt').write_text(f'x\n{nested}.{nested}.abc\n')
    (top / 'date.yaml').write_text('a: 2001-02-30\n')
    (top / 'date.txt').write_text('a: 2001-02-30\n')
    (top / 'lone.yaml').write_text('password: "hunter2\\ud83dhunter"\n')
    (top / 'pair.yaml').write_text('password: "hunter2\\u263ahunter"\n')
    (top / 'cr.txt').write_bytes(b'x\rpassword = "hunter2hunter"\r\nsecret: "hunter3hunter"\r')
    # For broken patterns: files that some filter ignores first, and lines that nobody looks at.
    (top / 'yarn.lock').write_text('password = "hunter2hunter"\n')
    (top / 'image.png').write_text('password = "hunter2hunter"\n')
    (top / 'empty').write_text('')
    (top / 'plain').write_text('nothing\n')
    (top / 'allowed').write_text('password = "hunter2hunter"  # pragma: allowlist secret\n')
    (top / 'late').write_text('password = "hunter2hunter"  # pragma: allowlist secret\n\nnothing\n')
    (top / 'binary').write_bytes(b'password = "hunter2hunter"\n\xff')
    git(top, 'add', '.')
    return top


def check_scan(probe: Path, trees, mode: str) -> bool:
    """A whole scan by the real transformers, detectors and filters."""
    choose_filters(mode)
    # Nothing here verifies secrets. This makes sure that none can leave the machine.
    os.environ.update(dict.fromkeys(('HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy'), 'http://127.0.0.1:9'))
    bad = files = total = crashes = 0
    home = os.getcwd()
    for tree in trees:
        os.chdir(tree)
        names = subprocess.run(['git', 'ls-files', '-z'], capture_output=True, check=True).stdout.decode().split('\0')[:-1]
        assert names, f'{tree} has no files to scan'
        with multiprocessing.get_context('fork').Pool(4) as pool:
            answers = dict(zip(names, pool.map(scan_one, names, chunksize=20)))
        files += len(names)
        good = [name for name in names if not isinstance(answers[name], str)]
        run = subprocess.run([probe, 'scan', mode, '4', '', *good], capture_output=True)
        fields, at = [], 0
        while at < len(run.stdout):
            size, = struct.unpack_from('<I', run.stdout, at)
            fields.append(run.stdout[at + 4:at + 4 + size].decode())
            at += 4 + size
        got = {}
        for i in range(0, len(fields), 6):
            got.setdefault(fields[i], []).append(tuple(fields[i:i + 6]))
        for name in good:
            total += len(answers[name])
            if got.get(name, []) != answers[name]:
                bad += 1
                if bad <= 5:
                    want, have = set(answers[name]), set(got.get(name, []))
                    print(f'FAIL scan of {tree}/{name}: missing {sorted(want - have)[:3]}, extra {sorted(have - want)[:3]}')
        failing = [name for name in names if name not in set(good)]
        if failing:
            # The original stops at the first file that fails.
            run = subprocess.run([probe, 'scan', mode, '4', '', *names], capture_output=True)
            if run.returncode != 1 or run.stdout or not run.stderr.startswith(f'crash: {failing[0]}: '.encode()):
                bad += 1
                print(f'FAIL scan of {tree}: want a failure of {failing[0]}, got {run.returncode} {run.stderr[:200]}')
        for name in failing:
            crashes += 1
            run = subprocess.run([probe, 'scan', mode, '1', '', name], capture_output=True)
            if run.returncode != 1 or run.stdout or not run.stderr.startswith(b'crash: ') or not (
                answers[name].encode() in run.stderr or name == 'date.yaml'
            ):
                bad += 1
                print(f'FAIL scan of {tree}/{name}: want {answers[name]}, got {run.returncode} {run.stderr[:200]}')
    os.chdir(home)
    print(f'scan {mode}: {bad} of {files} files wrong, {total} secrets, {crashes} files the original crashes on')
    return not bad


# Settings in the repository's own configuration, and whether they go wrong on purpose.
CONFIGS = [
    'core.quotePath false', 'core.quotePath true', 'core.bare true', 'core.bare maybe', 'core.fsmonitor true',
    'core.worktree ..', 'core.sparseCheckout true', 'core.untrackedCache true', 'core.commitGraph maybe',
    'core.ignoreCase true', 'core.autocrlf input', 'core.autocrlf maybe', 'index.sparse maybe', 'index.threads 1',
    'feature.manyFiles true', 'feature.manyFiles maybe', 'pack.useSparse maybe', 'fetch.writeCommitGraph maybe',
    'alias.ls-files status', 'pager.ls-files cat', 'advice.addEmbeddedRepo maybe', 'extensions.worktreeConfig true',
    'extensions.objectFormat sha256', 'extensions.nonsense 1', 'core.repositoryFormatVersion 1',
    'core.repositoryFormatVersion 7', 'include.path extra', 'user.name someone', 'color.ui auto', 'branch.a.remote origin',
    'branch.autoSetupMerge maybe', 'push.default nonsense', 'i18n.commitEncoding x', 'submodule.recurse true',
]
VARIABLES = [
    *[{}] * 25, {'GIT_EDITOR': 'vi'}, {'GIT_INDEX_FILE': '.git/other'}, {'GIT_DIR': 'nested/.git'},
    {'GIT_WORK_TREE': '..'}, {'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'core.quotePath', 'GIT_CONFIG_VALUE_0': 'false'},
    {'GIT_CONFIG_GLOBAL': 'extra'}, {'GIT_LITERAL_PATHSPECS': '1'}, {'GIT_CEILING_DIRECTORIES': '/tmp'},
]


def damage(rng: random.Random, data: bytearray) -> None:
    for _ in range(rng.choice([1, 1, 3]) if data else 0):
        # The header, and the flags and name of an entry, are where reading can go differently.
        at = rng.choice([rng.randrange(12), rng.randrange(len(data)), 12 + rng.randrange(60, 90), len(data) - rng.randrange(20, 60)])
        at = min(max(at, 0), len(data) - 1)
        data[at] = rng.choice([0, 1, 0x40, 0x80, 0xff, data[at] ^ (1 << rng.randrange(8))])


def check_damage(probe: Path, count: int, rng: random.Random) -> bool:
    """Many damaged copies of a few small indexes."""
    counts, bad = Counter(), 0
    top = Path(tempfile.mkdtemp(prefix='engine-damage-')).resolve()
    git(top, 'init', '-q')
    index = top / '.git/index'
    sources = []
    for names in (['a'], ['a', 'b', 'ab', 'dir/x', 'q"'], ['n' * 60, 'm/' + 'o' * 7, 'm.x', 'm0'] + [f'f{i}' for i in range(9)]):
        for name in names:
            (top / name).parent.mkdir(exist_ok=True)
            (top / name).write_text(name)
        git(top, 'add', '.')
        sources.append(index.read_bytes())
        git(top, 'write-tree')
        sources.append(index.read_bytes())
        git(top, 'update-index', '--skip-worktree', names[0])
        sources.append(index.read_bytes())
    for _ in range(count):
        data = bytearray(rng.choice(sources))
        damage(rng, data)
        if rng.random() < 0.1:
            del data[rng.randrange(len(data)):]
        index.write_bytes(data)
        got = subprocess.run([probe, 'index', str(top)], capture_output=True)
        want = subprocess.run(['git', '-C', str(top), 'ls-files'], capture_output=True)
        counts['read' if got.returncode == 0 else 'left to git'] += 1
        counts['git refuses'] += want.returncode != 0
        answer = os.fsencode(top) + b'\0' + (want.stdout if got.returncode == 0 else b'')
        if MAC:
            # There, git is always asked.
            wrong = got.returncode != 3 or got.stdout
        else:
            wrong = got.returncode not in (0, 4) or got.stdout != answer or got.returncode == 0 and want.returncode
        if wrong:
            bad += 1
            if bad <= 5:
                print(f'FAIL {data.hex()}: engine {got.returncode} {got.stdout}, git {want.returncode} {want.stdout} {want.stderr}')
    shutil.rmtree(top)
    print(f'damaged index: {bad} wrong; ' + ', '.join(f'{n} {k}' for k, n in counts.items()))
    return not bad


def change_repository(rng: random.Random, top: Path, home: Path) -> str:
    """Do something to the repository or its surroundings that may change what `ls-files` prints."""
    paths = [os.path.relpath(p, top) for p in everything(top) if not os.path.isdir(p)] or ['a']
    index = top / '.git/index'
    what = rng.choice([
        'nothing', 'add', 'intent', 'flags', 'conflict', 'update-index', 'sparse', 'config', 'config', 'config', 'global',
        'damage', 'damage', 'damage', 'damage', 'head', 'cut', 'garbage', 'lose', 'commit',
    ])
    if what == 'add':
        (top / rng.choice(['tab\there', 'x\x01\x7f\x1b', 'caf\u00e9 "q"', '\u2028', 'a' * 200, 'n\n', '\\'])).write_text('x')
        git(top, 'add', '.')
    elif what == 'intent':
        (top / 'later').write_text('x')
        git(top, 'add', '-N', 'later')
    elif what == 'flags':
        for path in rng.sample(paths, min(3, len(paths))):
            git(top, 'update-index', rng.choice(['--skip-worktree', '--assume-unchanged']), path)
    elif what == 'conflict':
        blob = subprocess.run(['git', '-C', str(top), 'hash-object', '-w', '--stdin'], input=b'x', capture_output=True)
        stages = rng.sample([1, 2, 3], rng.randint(1, 3))
        lines = ''.join(f'100644 {blob.stdout.decode().strip()} {n}\tboth {n % 2}\n' for n in stages)
        subprocess.run(['git', '-C', str(top), 'update-index', '--index-info'], input=lines.encode(), capture_output=True)
    elif what == 'update-index':
        what = rng.choice(['--index-version=4', '--index-version=3', '--split-index', '--untracked-cache', '--fsmonitor-valid a'])
        git(top, 'update-index', *what.split())
    elif what == 'sparse':
        git(top, 'sparse-checkout', 'init', '--cone', rng.choice(['--sparse-index', '--no-sparse-index']))
        git(top, 'sparse-checkout', 'set', 'a')
    elif what in ('config', 'global'):
        key, _, value = rng.choice(CONFIGS).partition(' ')
        if what == 'global':
            subprocess.run(['git', 'config', '--file', str(home / '.gitconfig'), key, value], check=True)
        else:
            subprocess.run(['git', 'config', '--file', str(top / '.git/config'), key, value], capture_output=True)
        what = f'{what} {key} {value}'
    elif what == 'commit':
        git(top, 'commit', '-qm', 'y')
        if rng.random() < 0.5:
            git(top, 'gc', '-q')
        git(top, 'write-tree')
    elif not index.is_file():
        return 'no index'
    elif what in ('damage', 'cut', 'garbage'):
        data = bytearray(index.read_bytes())
        if what == 'cut':
            del data[rng.randrange(len(data)):]
        elif what == 'garbage':
            data[-20:-20] = rng.choice([b'link', b'sdir', b'FSMN', b'ABCD', b'abcd', b'\0\0\0\0']) + struct.pack('>I', 4) + b'zzzz'
        else:
            damage(rng, data)
        index.write_bytes(data)
    elif what == 'head':
        what = rng.choice(['ref: refs/heads/none\n', 'junk\n', '', 'ref: elsewhere\n', '0' * 40 + '\n', 'ref:refs/heads/a'])
        (top / '.git/HEAD').write_text(what)
    elif what == 'lose':
        victim = top / '.git' / rng.choice(['index', 'config', 'objects', 'refs', 'HEAD'])
        shutil.rmtree(victim) if victim.is_dir() else victim.unlink(missing_ok=True)
        what = f'lose {victim.name}'
    return what


def check_index(probe: Path, trees: int, rng: random.Random) -> bool:
    """The engine's own reading of git's index against `git ls-files`, byte for byte."""
    counts, bad = Counter(), 0
    for _ in range(trees):
        box = Path(tempfile.mkdtemp(prefix='engine-index-')).resolve()
        base, home = box / 'x', box / 'home'
        base.mkdir()
        home.mkdir()
        make_tree(rng, base)
        (home / 'extra').write_text('[core]\nquotePath = false\n')
        (base / 'top/extra').write_text('[core]\nquotePath = false\n')
        old = os.environ['HOME']
        os.environ['HOME'] = str(home)
        done = []
        for _ in range(8):
            done.append(change_repository(rng, base / 'top', home) if (base / 'top/.git').is_dir() else 'no repository')
            extra = rng.choice(VARIABLES)
            for top in (base / 'top', base / 'top/nested', base / 'top/module', base / 'tree', base / 'top/bare.git', base):
                if not top.is_dir():
                    continue
                env = {**os.environ, **extra}
                got = subprocess.run([probe, 'index', str(top)], cwd=base / 'top', env=env, capture_output=True)
                asked = subprocess.run(
                    ['git', '-C', str(top), 'rev-parse', '--show-toplevel'], cwd=base / 'top', env=env, capture_output=True,
                )
                found = os.fsdecode(asked.stdout).strip()
                want = subprocess.run(['git', '-C', found or '/', 'ls-files'], cwd=base / 'top', env=env, capture_output=True)
                counts[{0: 'read', 4: 'only the top'}.get(got.returncode, 'left to git')] += 1
                counts['git refuses'] += (asked.returncode or want.returncode) != 0
                if got.returncode == 0:
                    counts['quoted names'] += want.stdout.count(b'\n"')
                    same = not (asked.returncode or asked.stderr or want.returncode)
                    same = same and got.stdout == os.fsencode(found) + b'\0' + want.stdout
                elif got.returncode == 4:
                    same = not (asked.returncode or asked.stderr) and got.stdout == os.fsencode(found) + b'\0'
                else:
                    same = got.returncode == 3 and not got.stdout and not got.stderr
                if not same:
                    bad += 1
                    if bad <= 5:
                        print(f'FAIL {top} after {done}, {extra}: engine {got.returncode}, git {want.returncode} {want.stderr[:200]}')
            if any(word.startswith(('damage', 'cut', 'garbage', 'lose', 'config', 'global')) for word in done) and rng.random() < 0.7:
                break
        os.environ['HOME'] = old
        subprocess.run(['chmod', '-R', 'u+rwx', str(box)], check=True)
        shutil.rmtree(box)
    print(f'index: {bad} wrong; ' + ', '.join(f'{n} {k}' for k, n in counts.items()))
    return not bad


def record(data: bytes) -> bytes:
    return struct.pack('<I', len(data)) + data


def python_lines(data: bytes) -> bytes:
    try:
        lines = io.TextIOWrapper(io.BytesIO(data), encoding='utf-8').readlines()
    except UnicodeDecodeError:
        return b'\xff' * 4
    out = [struct.pack('<I', len(lines))]
    for line in lines:
        out += [record(line.rstrip().encode()), record(line.removesuffix('\n').encode())]
    return b''.join(out)


PIECES = [
    b'\n', b'\r', b'\r\n', b'\n\r', b' ', b'\t', b'\x0b', b'\x0c', b'\x1c', b'\x1d', b'\x1e', b'\x1f', b'\xc2\x85',
    b'\xc2\xa0', b'\xe1\x9a\x80', b'\xe2\x80\x80', b'\xe2\x80\x8a', b'\xe2\x80\x8b', b'\xe2\x80\xa8', b'\xe2\x80\xa9',
    b'\xe2\x80\xaf', b'\xe2\x81\x9f', b'\xe3\x80\x80', b'\xe3\x80\x81', b'\xef\xbb\xbf', b'\x00', b'a', b'word', b'x' * 40,
    b'\xc3\xa9', b'\xf0\x9f\x94\x91', b'\x7f', b'!',
]
INVALID = [b'\xff', b'\x80', b'\xc0\x80', b'\xe2\x80', b'\xed\xa0\x80', b'\xf4\x90\x80\x80', b'\xf0\x9f']


def check_lines(probe: Path, count: int, rng: random.Random, corpus) -> bool:
    inputs = [b'', b'\n', b'\r', b'\r\n', b'a', b'a\r', b'\xef\xbb\xbf', *corpus]
    for i in range(count):
        parts = [rng.choice(PIECES) for _ in range(rng.choice([2, 5, 20, 100]))]
        if i % 10 == 0:
            parts.insert(rng.randrange(len(parts)), rng.choice(INVALID))
        if i % 25 == 0:
            parts = [bytes(rng.randrange(256) for _ in range(rng.randrange(6)))]
        inputs.append(b''.join(parts))
    for data in corpus[:200]:
        inputs += [data.replace(b'\n', b'\r\n'), data.replace(b'\n', b'\r'), data[:len(data) // 2]]
    path = CACHE / 'lines.bin'
    path.write_bytes(b''.join(map(record, inputs)))
    got = subprocess.run([probe, 'lines', path], capture_output=True, check=True).stdout
    at = bad = invalid = 0
    for data in inputs:
        want = python_lines(data)
        invalid += want == b'\xff' * 4
        if got[at:at + len(want)] != want:
            bad += 1
            print(f'FAIL lines of {data[:80]!r}: want {want[:80]!r}, got {got[at:at + 80]!r}')
            break
        at += len(want)
    bad += at != len(got) and not bad
    print(f'lines: {bad} wrong of {len(inputs)} inputs, {invalid} of them not text, {len(got)} bytes of answers')
    return not bad


def check_paths(probe: Path, count: int, rng: random.Random) -> bool:
    words = ['a', 'b', '..', '.', '', 'caf\u00e9', '\u65e5', '.x', '..y', '/', '//', 'ab']
    cases = []
    for _ in range(count):
        def path():
            return rng.choice(['', '/', '//', '///', './', '../']) + '/'.join(rng.choices(words, k=rng.randint(1, 6)))
        cases.append(('/' + '/'.join(rng.choices(['a', 'b', '\u65e5'], k=rng.randint(1, 3))), path() or 'a', rng.choice(['', path()])))
    file = CACHE / 'paths.bin'
    file.write_bytes(b''.join(record(part.encode()) for case in cases for part in case))
    got = subprocess.run([probe, 'paths', file], capture_output=True, check=True).stdout
    want, real, bad = [], os.getcwd, 0
    for cwd, path, start in cases:
        os.getcwd = lambda: cwd
        want.append(b''.join(record(x.encode()) for x in (
            posixpath.normpath(path), posixpath.relpath(path, start), path[len(start + '/'):],
        )))
    os.getcwd = real
    at = 0
    for case, answer in zip(cases, want):
        if got[at:at + len(answer)] != answer:
            bad += 1
            print(f'FAIL paths {case}: want {answer!r}, got {got[at:at + len(answer) + 8]!r}')
            break
        at += len(answer)
    print(f'paths: {bad} wrong of {len(cases)} cases')
    return not bad


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--trees', type=int, default=150)
    parser.add_argument('--seed', type=int, default=1)
    args = parser.parse_args()
    check_reference()
    CACHE.mkdir(exist_ok=True)
    os.environ.update(IDENTITY)
    probe = build('detect_secrets.engine_probe.main', 'engine-probe')
    django = (CACHE / 'corpus/django').resolve()
    corpus = [p.read_bytes() for p in sorted(django.glob('tests/**/*')) if p.is_file() and '.git' not in p.parts]
    if not corpus:
        sys.exit(f'{django} is missing; see tools/setup.sh')
    rng = random.Random(args.seed)
    troubles = Path(tempfile.mkdtemp(prefix='engine-troubles-')).resolve()
    make_troubles(troubles)
    parts = [
        lambda: check_paths(probe, 20_000, rng),
        lambda: check_lines(probe, 20_000, rng, corpus),
        lambda: check_scan(probe, [troubles, REF, django], 'bare'),
        lambda: check_scan(probe, [troubles, REF, django], 'hook'),
        *(
            lambda broken=broken: check_scan(probe, [troubles, REF], f'hook+{broken}')
            for broken in ('file', 'line', 'secret', 'file+line', 'line+secret')
        ),
        lambda: check_damage(probe, args.trees * 20, rng),
        lambda: check_index(probe, args.trees * 2, rng),
        lambda: check_listing(probe, args.trees, rng, django),
        lambda: check_listing(probe, args.trees * 2, rng, make=make_loops),
    ]
    home, passed = os.getcwd(), 0
    for part in parts:
        os.chdir(home)
        try:
            passed += part()
        except Exception:
            # The other parts can still tell something, but this one has checked nothing.
            print('FAIL a part of this gate stopped early:')
            traceback.print_exc(file=sys.stdout)
        sys.stdout.flush()
    shutil.rmtree(troubles)
    print(f'{passed} of {len(parts)} parts passed')
    return 0 if passed == len(parts) else 1


if __name__ == '__main__':
    sys.exit(main())
