"""Where the Python reference lives, and the checks that it is the pinned one."""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REF_SHA = '5e141933554a0b74e7341841f318be21e895339c'
REF = Path(os.environ.get('DS_REF', ROOT.parent / 'detect-secrets')).resolve()
CACHE = ROOT / '.cache'
BUILD = ROOT / 'build'
BLOOD = Path(os.environ.get('BLOOD', Path.home() / '.blood/bin/blood'))


def check_reference() -> None:
    def git(*args: str) -> str:
        return subprocess.run(
            ['git', '-C', str(REF), *args], check=True, capture_output=True, text=True,
        ).stdout.strip()

    if git('rev-parse', 'HEAD') != REF_SHA:
        sys.exit(f'{REF} is not at the pinned commit {REF_SHA}')
    if git('status', '--porcelain', '--untracked-files=no'):
        sys.exit(f'{REF} has local changes; the reference must stay pristine')


def build(entry: str, name: str) -> Path:
    out = BUILD / name
    out.parent.mkdir(parents=True, exist_ok=True)
    env = {'BLOOD_CC': 'clang-19', **os.environ}
    subprocess.run(
        [str(BLOOD), 'build', entry, '-o', str(out)],
        cwd=ROOT, env=env, check=True, stdout=subprocess.DEVNULL,
    )
    return out


def reference_bin(profile: str, name: str) -> Path:
    """`profile` is `plain` (pip install detect-secrets) or `extras` (with gibberish, word_list)."""
    return ROOT / f'.venv-{profile}' / 'bin' / name
