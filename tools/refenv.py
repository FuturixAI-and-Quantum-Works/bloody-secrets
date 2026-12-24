"""Where the Python reference lives, and the checks that it is the pinned one."""
import fcntl
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REF_SHA = '5e141933554a0b74e7341841f318be21e895339c'
PYTHON = '3.12.3'
REF = Path(os.environ.get('DS_REF', ROOT.parent / 'detect-secrets')).resolve()
CACHE = ROOT / '.cache'
BUILD = ROOT / 'build'
BLOOD = Path(os.environ.get('BLOOD', Path.home() / '.blood/bin/blood'))
HELD = []
MAC = sys.platform == 'darwin'
# Where programs under test find `git`, `python3` and the shell's tools. A Mac's own `sed` and the like
# take other options, and its `python3` is an old one, so `tools/ci_setup.sh` collects better ones.
PATH = f'{CACHE}/bin:/usr/bin:/bin' if MAC else '/usr/bin:/bin'
# The Python that runs custom plugins for the port.
SYSTEM_PYTHON = f'{CACHE}/bin/python3' if MAC else '/usr/bin/python3'
# The C compiler that links programs.
LINKER = 'clang' if MAC else 'clang-19'


def lock_cache() -> None:
    """Waits until no other gate uses this cache. They share its files and `work`, where parity cases run."""
    if HELD:
        return
    CACHE.mkdir(exist_ok=True)
    held = open(CACHE / 'gate.lock', 'w')
    try:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print('waiting for another gate in this worktree', file=sys.stderr, flush=True)
        fcntl.flock(held, fcntl.LOCK_EX)
    HELD.append(held)


def check_reference() -> None:
    lock_cache()

    def git(*args: str) -> str:
        return subprocess.run(
            ['git', '-C', str(REF), *args], check=True, capture_output=True, text=True,
        ).stdout.strip()

    if git('rev-parse', 'HEAD') != REF_SHA:
        sys.exit(f'{REF} is not at the pinned commit {REF_SHA}')
    if git('status', '--porcelain', '--untracked-files=no'):
        sys.exit(f'{REF} has local changes; the reference must stay pristine')
    for profile in ('plain', 'extras'):
        config = (ROOT / f'.venv-{profile}' / 'pyvenv.cfg').read_text()
        if f'version = {PYTHON}\n' not in config:
            sys.exit(f'.venv-{profile} must use Python {PYTHON}; some messages differ between 3.12 releases')


def build(entry: str, name: str) -> Path:
    out = BUILD / name
    out.parent.mkdir(parents=True, exist_ok=True)
    env = {'BLOOD_CC': LINKER, **os.environ}
    # `tools/release.sh` sets it, so that every gate can test what a release holds.
    target = ['--target', env['DS_TARGET']] if env.get('DS_TARGET') else []
    subprocess.run(
        [str(BLOOD), 'build', entry, '-o', str(out), *target],
        cwd=ROOT, env=env, check=True, stdout=subprocess.DEVNULL,
    )
    return out


def in_group(group: int) -> list:
    """The numbers and names of the running processes of a process group, on a system without `/proc`."""
    rows = subprocess.run(['ps', '-axo', 'pid=,pgid=,stat=,comm='], capture_output=True, text=True, check=True).stdout.splitlines()
    parts = [row.split(None, 3) for row in rows]
    return [(pid, Path(name).name) for pid, owner, state, name in parts if int(owner) == group and state[0] != 'Z']


def reference_bin(profile: str, name: str) -> Path:
    """`profile` is `plain` (pip install detect-secrets) or `extras` (with gibberish, word_list)."""
    return ROOT / f'.venv-{profile}' / 'bin' / name
