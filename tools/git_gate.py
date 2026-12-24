#!/usr/bin/env python3
"""Check what the engine says about a repository without starting git against what git says.

    .venv-extras/bin/python tools/git_gate.py [--worlds N] [--seed N] [--image IMAGE]

Each world is a small repository, a home directory, an environment and a `PATH`, all changed at random.
The engine may decline to answer; then it starts git, and the gate only counts that. An answer must be
what the original gets, and the original must get it without a word from git.

With `--image`, the same worlds run as root in a container of a local Docker image that has git and
Python. There the gate also changes owners, users, `SUDO_UID` and `/etc/gitconfig`.
"""
import argparse
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IDENTITY = {'GIT_AUTHOR_NAME': 'x', 'GIT_AUTHOR_EMAIL': 'x@x', 'GIT_COMMITTER_NAME': 'x', 'GIT_COMMITTER_EMAIL': 'x@x'}

COMMON = [
    '[user]\n\tname = Zo\u00eb Someone\n\temail = a@example.com\n', '[core]\n\tautocrlf = input\n', '[core]\n\tautocrlf = true\n',
    '[core]\n\teditor = code --wait\n', '[core]\n\texcludesFile = ~/.gitignore\n', '[init]\n\tdefaultBranch = main\n',
    '[credential "https://github.com"]\n\thelper =\n\thelper = !/usr/bin/gh auth git-credential\n', '[credential]\n\thelper = store\n',
    '[alias]\n\tlg = "log --graph --pretty=format:\'%h\\t%s\'"\n\tst = status # short\n', '[pull]\n\trebase = true\n',
    '[push]\n\tdefault = simple\n\tautoSetupRemote = true\n', '[color]\n\tui = auto\n', '[color "diff"]\n\tmeta = yellow bold\n',
    '[filter "lfs"]\n\tclean = git-lfs clean -- %f\n\trequired = true\n', '; note\n\n[fetch]\n\tprune = true\n',
    '[remote "origin"]\n\turl = https://example.com/a.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n',
    '[branch "main"]\n\tremote = origin\n\tmerge = refs/heads/main\n', '[safe]\n\tdirectory = /somewhere\n',
    '[http "https://github.com/"]\n\textraheader = AUTHORIZATION: basic eDp5\n', '[gc]\n\tauto = 0\n', '[merge]\n\tconflictstyle = diff3\n',
    '[commit]\n\tgpgsign = true\n', '[submodule "a"]\n\tactive = true\n\turl = ../a\n', '[url "git@github.com:"]\n\tinsteadOf = gh:\n',
]
KEYS = [
    f'core.{name}' for name in (
        'repositoryFormatVersion', 'bare', 'fileMode', 'ignoreCase', 'symlinks', 'precomposeUnicode', 'logAllRefUpdates',
        'autocrlf', 'safecrlf', 'eol', 'editor', 'pager', 'askPass', 'sshCommand', 'excludesFile', 'attributesFile',
        'hooksPath', 'quotePath', 'worktree', 'fsmonitor', 'sparseCheckout', 'splitIndex', 'untrackedCache', 'whitespace',
        'commitGraph', 'abbrev', 'compression', 'sharedRepository', 'preloadIndex', 'commentChar', 'protectNTFS', 'createObject',
        'checkRoundtripEncoding', 'notesRef', 'bigFileThreshold', 'disambiguate', 'fsync', 'trustctime', 'checkStat',
    )
] + [
    'user.name', 'user.email', 'user.signingKey', 'user.useConfigOnly', 'author.name', 'committer.email', 'i18n.commitEncoding',
    'i18n.logOutputEncoding', 'i18n.other', 'advice.detachedHead', 'advice.unknown', 'advice.addEmbeddedRepo', 'branch.autoSetupMerge',
    'branch.autoSetupRebase', 'branch.sort', 'branch.main.remote', 'branch.main.rebase', 'color.ui', 'color.pager', 'color.branch',
    'color.diff.new', 'color.advice', 'fetch.prune', 'fetch.pruneTags', 'fetch.negotiationAlgorithm', 'fetch.writeCommitGraph',
    'gc.auto', 'gc.writeCommitGraph', 'push.default', 'push.autoSetupRemote', 'push.followTags', 'push.gpgSign', 'push.recurseSubmodules',
    'pager.ls-files', 'pager.rev-parse', 'index.version', 'index.threads', 'index.sparse', 'feature.manyFiles', 'pack.useSparse',
    'pack.packSizeLimit', 'extensions.worktreeConfig', 'extensions.objectFormat', 'extensions.refStorage', 'extensions.partialClone',
    'extensions.nonsense', 'include.path', 'includeIf.gitdir:/.path', 'mailmap.file', 'sparse.expectFilesOutsideOfPatterns',
    'attr.tree', 'trace2.normalTarget', 'trace2.eventTarget', 'trace2.configParams',
] + [f'{section}.{key}' for section in (
    'alias', 'blame', 'commit', 'credential', 'delta', 'diff', 'difftool', 'filter', 'format', 'gpg', 'gui', 'help', 'http', 'init',
    'interactive', 'lfs', 'log', 'maintenance', 'merge', 'mergetool', 'protocol', 'pull', 'rebase', 'remote', 'rerere', 'safe',
    'sendemail', 'sequence', 'stash', 'status', 'submodule', 'tag', 'url', 'nonsense',
) for key in (
    'ls-files', 'autocorrect', 'sub.name', 'recurse', 'version', 'color', 'renames', 'directory', 'bareRepository', 'showUntrackedFiles',
    'defaultBranch', 'auto', 'date', 'helper', 'x.promisor', 'x.url', 'x.required', 'pushDefault', 'algorithm', 'a.b.c.d',
)]
VALUES = [
    'true', 'false', 'yes', 'no', 'on', 'off', 'TRUE', '0', '1', '2', '-1', '', None, 'maybe', 'input', 'always', 'never', 'auto', 'lf',
    'crlf', 'native', 'warn', 'simple', 'inherit', 'nothing', 'nonsense', '~/x', '~nobody/x', '~nosuchuser/x', '/x', '%(prefix)/x', 'x y',
    '..', '"false"', '"0"', 'fa"ls"e', 'true # x', 'false;x', '"a # b"', 'a\\tb', 'a\\qb', '"open', 'a\\\\', 'a \\', '\u00e9', 'local',
    ':(optional)/x', 'red', '10g', '1k', 'ls-files', '~', '~/', '0x1', '"" ',
]
PIECES = [
    '[', ']', '"', ' ', '\t', '\n', '\n', '=', '#', ';', '\\', '\r', '\r\n', '\0', '\x0b', '\x7f', '\ufeff', '.', '-', '_', '\u00e9', 'x',
    '[core]\n', '[core]', '[a "b"]\n', '[a  "b"]\n', '[a.b]\n', '[ core ]\n', '[a "b\\"c"]\n', '[core] bare = true\n', 'bare = false\n', 'key\n',
    '[user]\n', 'name = x', '1a = x\n', 'a_b = x\n', '[]\n', '[a "b]\n', '[alias "x\\y"]\n', '[-]\n',
]
VARIABLES = [
    {'GIT_EDITOR': 'vi', 'GIT_PAGER': 'cat', 'GIT_ASKPASS': '/x', 'GIT_TERMINAL_PROMPT': '0'}, {'GIT_SSH_COMMAND': 'ssh -v'},
    {'GIT_DIR': '.git'}, {'GIT_DIR': 'nope'}, {'GIT_WORK_TREE': '..'}, {'GIT_INDEX_FILE': '.git/other'}, {'GIT_CEILING_DIRECTORIES': 'TOP'},
    {'GIT_CEILING_DIRECTORIES': 'BOX'}, {'GIT_DISCOVERY_ACROSS_FILESYSTEM': '1'}, {'GIT_CONFIG_NOSYSTEM': '1'}, {'GIT_CONFIG_GLOBAL': '/dev/null'},
    {'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'core.quotePath', 'GIT_CONFIG_VALUE_0': 'false'}, {'GIT_CONFIG_COUNT': 'x'},
    {'GIT_TEST_ASSUME_DIFFERENT_OWNER': '1'}, {'GIT_TRACE': '1'}, {'GIT_TRACE2': '1'}, {'GIT_OBJECT_DIRECTORY': '/nope'},
    {'GIT_COMMON_DIR': 'x'}, {'GIT_LITERAL_PATHSPECS': 'maybe'}, {'GIT_NAMESPACE': 'x'}, {'GIT_EXEC_PATH': '/nope'}, {'GIT_': 'x'},
    {'GIT_OPTIONAL_LOCKS': '0'}, {'XDG_CONFIG_HOME': ''}, {'XDG_CONFIG_HOME': 'xdg'}, {'XDG_CONFIG_HOME': 'BOX/xdg'}, {'HOME': ''},
    {'HOME': 'relative'}, {'HOME': 'BOX/none'}, {'HOME': None}, {'LANG': 'de_DE.UTF-8', 'LC_ALL': 'C'}, {'PWD': '/nope'}, {'SUDO_UID': '0'},
]


def run_git(top: Path, *args: str, env=None) -> bytes:
    return subprocess.run(['git', '-C', str(top), *args], env=env, capture_output=True, check=True).stdout


def random_config(rng: random.Random) -> str:
    parts = rng.sample(COMMON, rng.randint(0, 4))
    for _ in range(rng.choice([0, 0, 0, 0, 1, 2])):
        section, _, key = rng.choice(KEYS[:85] if rng.random() < 0.6 else KEYS).partition('.')
        name, _, key = key.rpartition('.')
        value = rng.choice(VALUES)
        section = rng.choice([section, section, section.upper()])
        head = f'[{section} "{name}"]' if name else f'[{section}]'
        parts.append(f'{head}\n\t{key}' + ('' if value is None else f'{rng.choice([" = ", "=", "  =   "])}{value}') + '\n')
    rng.shuffle(parts)
    text = ''.join(parts)
    if rng.random() < 0.1:
        for _ in range(rng.randint(1, 3)):
            at = rng.randint(0, len(text))
            text = text[:at] + rng.choice(PIECES) + text[at + rng.choice([0, 0, 1, 3]):]
    if rng.random() < 0.1:
        text = text.rstrip('\n')
    return text


def add_to_config(rng: random.Random, path: Path) -> None:
    old = path.read_text() if path.is_file() else ''
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes((old + random_config(rng)).encode())


def odd_path(rng: random.Random, box: Path, usual: str) -> str:
    """A `PATH` with something about `git` in its first directory."""
    first, real = box / 'bin', shutil.which('git', path=usual)
    first.mkdir()
    kind = rng.choice(['none', 'plain', 'not executable', 'not executable', 'folder', 'link', 'broken link', 'script', 'copy', 'relative', 'empty', 'empty', 'empty',
                       'nowhere', 'other program', 'partly executable', 'cut copy'])
    git = first / 'git'
    if kind == 'none':
        return str(first)
    if kind in ('not executable', 'partly executable'):
        shutil.copy(real, git)
        git.chmod(0o644 if kind == 'not executable' else rng.choice([0o100, 0o544, 0o611]))
        if rng.random() < 0.7:
            return str(first)
    elif kind == 'folder':
        git.mkdir()
    elif kind == 'link':
        git.symlink_to(real)
    elif kind == 'broken link':
        git.symlink_to('nowhere')
    elif kind == 'script':
        git.write_text('#!/bin/sh\necho /other\n')
        git.chmod(0o755)
    elif kind == 'copy':
        shutil.copy(real, git)
    elif kind == 'cut copy':
        data = Path(real).read_bytes()
        git.write_bytes(data[:rng.choice([0, 10, 64, len(data) // 2])])
        git.chmod(0o755)
    elif kind == 'other program':
        shutil.copy(shutil.which('ls', path=usual), git)
    elif kind == 'relative':
        return f'bin:{usual}'
    elif kind == 'empty':
        # An empty entry is the working directory.
        for top in (box / 'x').iterdir():
            (top / 'git').write_text('#!/bin/sh\necho /other\n')
            (top / 'git').chmod(0o755)
        return rng.choice(['', f':{usual}', f'{first}::{usual}'])
    elif kind == 'nowhere':
        return f'{box}/nope:{box}/home/.gitconfig:{usual}'
    return f'{first}:{usual}'


def damage(rng: random.Random, top: Path, box: Path) -> str:
    """Do something to the repository itself."""
    dot = top / '.git'
    what = rng.choice(['HEAD', 'HEAD', 'HEAD', 'lose', 'mode', 'mode', 'mode', 'link', 'file', 'commondir', 'commondir', 'bare', 'inner', 'inner HEAD', 'index', 'conflict',
                       'worktree', 'config.worktree', 'attributes', 'mount-like', 'parent'])
    if what == 'HEAD':
        head = rng.choice([
            'ref: refs/heads/none\n', 'ref: refs/heads/none', 'ref:refs/heads/a\n', 'ref: refs/heads/a \n', 'ref: refs/heads/\n', '', 'x\n', 'ref: a\n',
            'a' * 40 + '\n', 'A' * 40 + '\n', 'a' * 40, 'a' * 39 + '\n', 'a' * 64 + '\n', 'a' * 40 + ' x\n', 'ref: refs/tags/x\n', 'ref:\trefs/heads/a\n',
            'ref: refs/heads/' + 'n' * 300 + '\n', 'ref: refs/heads/a\nmore\n', 'ref: refs/heads/a..b\n', 'ref: refs/heads/\0\n', 'ref: refs/heads/\u00e9\n',
        ])
        (dot / 'HEAD').write_text(head)
        return f'HEAD {head[:30]!r}'
    if what in ('lose', 'mode', 'link', 'file'):
        name = rng.choice(['objects', 'refs', 'HEAD', 'config', 'index', '.'])
        victim = dot / name if name != '.' else dot
        what += f' {name}'
        if not victim.exists():
            return what
        if what.startswith('mode'):
            victim.chmod(rng.choice([0, 0o100, 0o200, 0o400, 0o500, 0o600, 0o700, 0o755]))
        else:
            moved = box / 'moved'
            if moved.exists():
                return what
            victim.rename(moved)
            if what.startswith('link'):
                victim.symlink_to(moved)
            elif what.startswith('file'):
                victim.write_text(rng.choice(['', 'gitdir: ../moved\n', f'gitdir: {moved}\n']))
    elif what == 'commondir':
        (dot / 'commondir').write_text(rng.choice(['', '.\n', '../x\n']))
    elif what == 'bare':
        subprocess.run(['git', 'init', '-q', '--bare', str(top / 'sub/deep')], capture_output=True)
    elif what == 'inner':
        inner = top / 'sub/.git'
        rng.choice([inner.mkdir, lambda: inner.write_text('x'), lambda: inner.symlink_to('nope'), lambda: run_git(top / 'sub', 'init', '-q')])()
    elif what == 'inner HEAD':
        (top / 'sub/HEAD').write_text('ref: refs/heads/a\n')
    elif what == 'index':
        data = bytearray((dot / 'index').read_bytes()) if (dot / 'index').is_file() else bytearray(b'DIRC')
        if data:
            data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
        (dot / 'index').write_bytes(data)
    elif what == 'worktree':
        subprocess.run(['git', '-C', str(top), 'worktree', 'add', '-q', '-f', '--detach', str(top / 'sub/deep/tree')], capture_output=True)
    elif what == 'config.worktree':
        (dot / 'config.worktree').write_text('[core]\n\tbare = true\n')
    elif what == 'attributes':
        (top / '.gitattributes').write_text('* text=auto\n[attr]x\n')
        (top / '.gitmodules').write_text('[broken\n')
    elif what == 'parent':
        (top.parent / '.git').mkdir(exist_ok=True)
    elif what == 'conflict':
        blob = subprocess.run(['git', '-C', str(top), 'hash-object', '-w', '--stdin'], input=b'x', capture_output=True).stdout.decode().strip()
        lines = ''.join(f'100644 {blob} {n}\tboth\n' for n in rng.sample([1, 2, 3], 2))
        subprocess.run(['git', '-C', str(top), 'update-index', '--index-info'], input=lines.encode(), capture_output=True)
    return what


def make_world(rng: random.Random, box: Path, usual: str, owners: bool):
    """Builds everything in `box`. Returns the repository's top, the environment, the user and a description."""
    if owners:
        Path('/etc/gitconfig').unlink(missing_ok=True)
    top = box / 'x' / rng.choice(['top'] * 6 + ['with space', ' lead', 'trail ', 'caf\u00e9', 'new\nline', 'end\u2028', 'end\n', 'a:b', '"q"'])
    (top / 'sub/deep').mkdir(parents=True)
    home = box / 'home'
    home.mkdir()
    env = {'PATH': usual, 'HOME': str(home)}
    done = []
    if rng.random() < 0.95:
        run_git(top, 'init', '-q', env=env)
        for name in ['a', 'sub/b', 'sub/deep/c.py', *rng.sample(['tab\there', 'caf\u00e9', 'q"', 'z z', '\u2028'], 2)]:
            (top / name).write_text('x')
        if rng.random() < 0.85:
            run_git(top, 'add', '.', env=env)
            if rng.random() < 0.7:
                run_git(top, 'commit', '-qm', 'x', env={**env, **IDENTITY})
    else:
        done.append('no repository')
    uid = 0
    if done:
        return top, env, uid, done
    if rng.random() < 0.5:
        add_to_config(rng, top / '.git/config')
        done.append('local config')
    if rng.random() < 0.5:
        add_to_config(rng, home / '.gitconfig')
        done.append('global config')
    if rng.random() < 0.2:
        add_to_config(rng, rng.choice([home / '.config', box / 'xdg']) / 'git/config')
        done.append('xdg config')
        env['XDG_CONFIG_HOME'] = rng.choice(['', str(box / 'xdg'), str(home / '.config')])
    if rng.random() < 0.05:
        victim = rng.choice([top / '.git/config', home / '.gitconfig', home / '.config/git/config', home / '.config'])
        if victim.exists():
            victim.chmod(rng.choice([0, 0o200, 0o400]))
            done.append(f'mode of {victim.name}')
    for _ in range(rng.choice([0, 0, 0, 1, 1, 2])):
        try:
            done.append(damage(rng, top, box))
        except (OSError, subprocess.CalledProcessError):
            done.append('damage failed')
    if rng.random() < 0.15:
        for name, value in rng.choice(VARIABLES).items():
            done.append(f'{name}={value}')
            if value is None:
                env.pop(name)
            else:
                env[name] = value.replace('BOX', str(box)).replace('TOP', str(top))
    if rng.random() < 0.2:
        env['PATH'] = odd_path(rng, box, usual)
        done.append(f'PATH {env["PATH"]} {[oct(p.lstat().st_mode) for p in (box / "bin").glob("*")]}')
    if owners:
        uid = rng.choice([0, 1000, 1000])
        if rng.random() < 0.2:
            env['SUDO_UID'] = rng.choice(['0', '1000', '2000', 'x', ''])
        system = Path('/etc/gitconfig')
        if rng.random() < 0.3:
            add_to_config(rng, system)
            system.chmod(rng.choice([0o644, 0o644, 0o644, 0o600]))
            done.append('system config')
        owner = rng.choice([uid, uid, uid, 0, 1000, 2000])
        subprocess.run(['chown', '-hR', str(owner), str(box)], check=True)
        box.chmod(0o755)
        done.append(f'user {uid}, owner {owner}, SUDO_UID {env.get("SUDO_UID")}')
        if rng.random() < 0.4:
            victim = rng.choice([top, top / '.git', top / '.git/HEAD', top / '.git/config', top / '.git/objects', top / '.git/refs', top / 'sub',
                                 top / '.git/index', top.parent, home / '.gitconfig'])
            if os.path.lexists(victim):
                other = rng.choice([0, 1000, 2000])
                os.lchown(victim, other, 0)
                done.append(f'{victim.name} belongs to {other}')
    return top, env, uid, done


def original(cwd: str, root: str, env: dict, user: dict):
    """`get_root_directory` and the command of `get_tracked_files`, in a process of their own."""
    code = (
        'import subprocess, sys\n'
        'root = sys.argv[1]\n'
        'top = subprocess.check_output(["git", *(["-C", root] if root else []), "rev-parse", "--show-toplevel"]).decode().strip()\n'
        'files = subprocess.check_output(["git", "-C", top, "ls-files"], stderr=subprocess.PIPE)\n'
        'sys.stdout.buffer.write(top.encode() + b"\\0" + files)\n'
    )
    return subprocess.run([sys.executable, '-I', '-c', code, root], cwd=cwd, env={**env, 'PYTHONUTF8': '1'}, capture_output=True, **user)


def check_worlds(probe, count: int, rng: random.Random, usual: str, owners: bool) -> bool:
    counts, bad = Counter(), 0
    for number in range(count):
        box = Path(tempfile.mkdtemp(prefix='engine-world-')).resolve()
        top, env, uid, done = make_world(rng, box, usual, owners)
        user = {'user': uid, 'group': uid, 'extra_groups': []} if owners else {}
        (box / 'link').symlink_to(top)
        for place in rng.sample([top] * 6 + [top / 'sub', top / 'sub/deep', box / 'link', box / 'link/sub'] * 2 + [top / '.git', box / 'x'], 3):
            root = rng.choice(['', '', str(place)])
            cwd = str(box / 'x' if root else place)
            try:
                got = subprocess.run([*probe, 'index', root or '.'], cwd=cwd, env=env, capture_output=True, **user)
            except (PermissionError, FileNotFoundError, NotADirectoryError):
                continue
            counts['runs'] += 1
            want = original(cwd, root, env, user)
            answer, git_top = got.stdout, want.stdout.split(b'\0')[0]
            if got.returncode == 0:
                counts['answered'] += 1
                same = want.returncode == 0 and not want.stderr and answer == want.stdout
            elif got.returncode == 4:
                # The top is certain, the index is not.
                counts['answered for the top only'] += 1
                same = b'rev-parse' not in want.stderr and (want.returncode != 0 or answer == git_top + b'\0')
            else:
                counts['declined'] += 1
                counts['declined where git fails'] += want.returncode != 0
                same = got.returncode in (1, 3) and not answer
            if not same:
                bad += 1
                if bad <= 8:
                    print(f'FAIL world {number} {cwd!r} root={root!r} after {done}\n   engine {got.returncode} {answer!r} {got.stderr[-200:]!r}\n'
                          f'   git {want.returncode} {want.stdout!r} {want.stderr[-300:]!r}')
                    for file in (top / '.git/config', box / 'home/.gitconfig', box / 'home/.config/git/config', box / 'xdg/git/config',
                                 Path('/etc/gitconfig')):
                        if file.is_file() and os.access(file, os.R_OK):
                            print(f'   {file}: {file.read_bytes()!r}')
        subprocess.run(['chmod', '-R', 'u+rwx', str(box)], check=True)
        shutil.rmtree(box)
    print(f'worlds: {bad} wrong; ' + ', '.join(f'{n} {k}' for k, n in counts.items()))
    return not bad


def check_configs(probe, usual: str, texts, name: str) -> bool:
    """One plain repository with many configurations. Git runs only where the engine answers."""
    box = Path(tempfile.mkdtemp(prefix='engine-config-')).resolve()
    top, home = box / 'top', box / 'home'
    top.mkdir()
    home.mkdir()
    env = {'PATH': usual, 'HOME': str(home)}
    run_git(top, 'init', '-q', env=env)
    (top / 'caf\u00e9').write_text('x')
    run_git(top, 'add', '.', env=env)
    usual_local = (top / '.git/config').read_text()
    counts, bad = Counter(), 0
    for where, text in texts:
        (top / '.git/config').write_bytes((usual_local + (text if where == 'local' else '')).encode())
        (home / '.gitconfig').write_bytes((text if where == 'global' else '').encode())
        got = subprocess.run([*probe, 'index', '.'], cwd=top, env=env, capture_output=True)
        counts['answered' if got.returncode == 0 else 'declined'] += 1
        if got.returncode:
            continue
        want = original(str(top), '', env, {})
        if want.returncode or want.stderr or want.stdout != got.stdout:
            bad += 1
            if bad <= 8:
                print(f'FAIL {where} {text!r}: {want.returncode} {want.stderr[-300:]!r} {want.stdout!r}')
    shutil.rmtree(box)
    print(f'{name}: {bad} wrong; ' + ', '.join(f'{n} {k}' for k, n in counts.items()))
    return not bad


def every_setting(rng: random.Random, share: float):
    """Every setting this git knows, and more, with a share of the values, in both files."""
    known = subprocess.run(['git', 'help', '--config'], capture_output=True, text=True).stdout.split()
    names = {re.sub(r'<[^>]*>|\*', 'x', word) for word in known if re.fullmatch(r'[a-zA-Z0-9]+\.\S+', word)}
    for key in sorted(names | set(KEYS)):
        section, _, rest = key.partition('.')
        inner, _, last = rest.rpartition('.')
        head = f'[{section} "{inner}"]' if inner else f'[{section}]'
        for value in VALUES:
            if key in KEYS[:40] or rng.random() < share:
                yield rng.choice(['local', 'global']), f'{head}\n\t{last}' + ('\n' if value is None else f' = {value}\n')


def mutated_texts(rng: random.Random, count: int):
    for _ in range(count):
        text = ''.join(rng.sample(COMMON, rng.randint(1, 3)))
        for _ in range(rng.randint(1, 2)):
            at = rng.randint(0, len(text))
            text = text[:at] + rng.choice(PIECES) + text[at + rng.choice([0, 0, 1, 3]):]
        yield rng.choice(['local', 'global']), text


def check_mounts(probe) -> bool:
    """A file system that begins inside the work tree, where git stops looking."""
    top = Path('/mounts/top')
    run_git(top, 'init', '-q')
    (top / 'sub/inner').mkdir(exist_ok=True)
    env = {'PATH': os.environ['PATH'], 'HOME': '/nonexistent'}
    bad = 0
    for cwd, expected in ((top, 0), (top / 'sub', 3), (top / 'sub/inner', 3)):
        want = original(str(cwd), '', env, {})
        got = subprocess.run([*probe, 'index', '.'], cwd=cwd, env=env, capture_output=True)
        bad += (want.returncode == 0) != (expected == 0) or got.returncode != expected
    print(f'mounts: {bad} wrong of 3')
    return not bad


def check_ordinary(probe, usual: str) -> bool:
    """Repositories where git must not be needed."""
    box = Path(tempfile.mkdtemp(prefix='engine-ordinary-')).resolve()
    home = box / 'home'
    home.mkdir()
    env = {'PATH': usual, 'HOME': str(home)}
    source = box / 'source'
    source.mkdir()
    run_git(source, 'init', '-q', '-b', 'main', env=env)
    (source / 'a.py').write_text('x')
    run_git(source, 'add', '.', env=env)
    run_git(source, 'commit', '-qm', 'x', env={**env, **IDENTITY})

    def clone(name: str, *args: str) -> Path:
        subprocess.run(['git', 'clone', '-q', *args, f'file://{source}', str(box / name)], env=env, check=True, capture_output=True)
        return box / name

    def actions(name: str) -> Path:
        """The commands of `actions/checkout`, versions 4 and 5, for one commit."""
        top = box / name
        top.mkdir()
        commit = run_git(source, 'rev-parse', 'HEAD').decode().strip()
        for args in (
            ['init', '-q'], ['remote', 'add', 'origin', f'file://{source}'], ['config', '--local', 'gc.auto', '0'],
            ['config', '--local', 'http.https://github.com/.extraheader', 'AUTHORIZATION: basic eDp5'],
            ['-c', 'protocol.version=2', 'fetch', '--no-tags', '--prune', '--no-recurse-submodules', '--depth=1', 'origin',
             f'+{commit}:refs/remotes/origin/main'],
            ['checkout', '--progress', '--force', '-B', 'main', 'refs/remotes/origin/main'],
        ):
            run_git(top, *args, env=env)
        return top

    def newer_actions(name: str) -> Path:
        """Since version 6 the token is in a file of its own, which the configuration includes."""
        top = actions(name)
        run_git(top, 'config', '--unset-all', 'http.https://github.com/.extraheader', env=env)
        run_git(top, 'config', f'includeIf.gitdir:{top}/.git.path', '/home/runner/work/_temp/git-credentials.config', env=env)
        return top

    fresh = box / 'fresh'
    fresh.mkdir()
    run_git(fresh, 'init', '-q', env=env)
    normal = clone('normal')
    many = clone('many')
    run_git(many, 'checkout', '-q', '-b', 'topic', env=env)
    run_git(many, 'config', 'branch.topic.remote', 'origin', env=env)
    run_git(many, 'remote', 'add', 'fork', 'https://example.com/fork.git', env=env)
    run_git(many, 'config', 'core.autocrlf', 'input', env=env)
    run_git(many, 'gc', '-q', env=env)
    user = '[user]\n\tname = Some One\n\temail = a@example.com\n'
    cases = [
        ('a fresh git init', fresh, '', True), ('a clone', normal, '', True), ('a directory in a clone', normal, '', True),
        ('a shallow clone', clone('shallow', '--depth=1'), '', True), ('GitHub Actions checkout, v4 and v5', actions('ci'), '', True),
        ('GitHub Actions checkout, v6 with its token', newer_actions('ci6'), '', False),
        ('user.name and user.email', normal, user, True), ('remotes, branches, autocrlf, gc', many, user, True),
        ('a long global configuration', many, ''.join(COMMON), True),
    ]
    bad = 0
    for name, top, config, expected in cases:
        # `git_find.blood` only knows git on Linux.
        expected = expected and sys.platform == 'linux'
        (home / '.gitconfig').write_text(config)
        cwd = top
        if name.startswith('a directory'):
            cwd = top / 'inner'
            cwd.mkdir()
        got = subprocess.run([*probe, 'index', '.'], cwd=cwd, env=env, capture_output=True)
        want = original(str(cwd), '', env, {})
        right = want.returncode == 0 and (got.returncode == 0) == expected and (not expected or got.stdout == want.stdout)
        bad += not right
        print(f'{"" if right else "FAIL "}{name}: {"no git needed" if got.returncode == 0 else "left to git"}')
    shutil.rmtree(box)
    return not bad


def in_container(probe: Path, args) -> bool:
    """Runs this file as root in a container without network, with the probe and the libraries it needs."""
    box = Path(tempfile.mkdtemp(prefix='engine-image-')).resolve()
    shutil.copy(probe, box / 'probe')
    shutil.copy(__file__, box / 'git_gate.py')
    for line in subprocess.run(['ldd', str(probe)], capture_output=True, text=True, check=True).stdout.splitlines():
        for word in line.split():
            if word.startswith('/'):
                shutil.copy(word, box / Path(word).name)
    box.chmod(0o755)
    done = subprocess.run([
        'docker', 'run', '--rm', '--network', 'none', '--tmpfs', '/mounts/top/sub', '--entrypoint', 'python3', '-v', f'{box}:/gate:ro', args.image,
        '/gate/git_gate.py', '--inside', '--worlds', str(args.worlds), '--seed', str(args.seed), '--share', str(args.share),
    ])
    shutil.rmtree(box)
    return done.returncode == 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--worlds', type=int, default=1000)
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--image')
    parser.add_argument('--share', type=float, default=0.05, help='of the values tried for each setting')
    parser.add_argument('--inside', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.inside:
        os.environ['HOME'] = '/nonexistent'
        probe = [f'/gate/{next(p.name for p in Path("/gate").iterdir() if p.name.startswith("ld-"))}', '--library-path', '/gate', '/gate/probe']
        usual = os.environ['PATH']
    else:
        from refenv import build
        path = build('detect_secrets.engine_probe.main', 'engine-probe')
        if args.image:
            return 0 if in_container(path, args) else 1
        probe, usual = [str(path)], f'{Path(shutil.which("git")).parent}:/usr/bin:/bin'
    print(subprocess.run(['git', '--version'], capture_output=True, text=True, check=True).stdout.strip())
    ok = check_ordinary(probe, usual)
    if args.inside:
        ok = check_mounts(probe) and ok
    rng = random.Random(args.seed)
    ok = check_configs(probe, usual, every_setting(rng, args.share), 'settings') and ok
    ok = check_configs(probe, usual, mutated_texts(rng, args.worlds * 3), 'damaged configurations') and ok
    ok = check_worlds(probe, args.worlds, rng, usual, args.inside) and ok
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
