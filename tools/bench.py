#!/usr/bin/env python3
"""Time the port against the Python reference: both builds on Linux, the only one on a Mac. Use `-k TEXT` to pick scenarios.

The static build needs `musl-dev`. Times are medians, except that Python scans Django only once.

A speedup is printed only for scenarios whose output matches the reference: a fast wrong
answer is not a result. Reference times are cached in .cache/bench.json; `--fresh` redoes them.
"""
import argparse
import json
import os
import platform
import subprocess
import sys
import tempfile
from pathlib import Path

from cases import Case
from cases import CASES
from parity import environment
from parity import execute
from parity import ENTRIES
from parity import prepare
from parity import reference
from refenv import BLOOD
from refenv import BUILD
from refenv import CACHE
from refenv import check_reference
from refenv import LINKER
from refenv import MAC
from refenv import reference_bin
from refenv import ROOT

PROFILE = 'plain'
# Options and environment of each build, as in `tools/release.sh`.
BUILDS = {'macos': ([], {})} if MAC else {
    'glibc': ([], {'BLOOD_NO_RELR': '1'}),
    'static': (['--target', f'{platform.machine()}-unknown-linux-musl'], {}),
}
if platform.machine() == 'aarch64':
    os.environ.setdefault('BLOOD_CPU', 'generic')
BY_NAME = {case.name: case for case in CASES}
SCENARIOS = {
    'startup': BY_NAME['cli/version'],
    'one string': BY_NAME['string/aws'],
    'hook, one file': BY_NAME['hook/secret'],
    'detect-secrets repo': BY_NAME['scan/repo'],
    'django': BY_NAME['scan/django'],
    'django, one core': Case('scan/django-one-core', ('-c', '1', 'scan', '-n'), tree='django'),
}


def build_like_release(entry: str, kind: str, name: str) -> Path:
    """The program that users download.

    Blood keeps what it built before in a store, and code built on top of older commits is laid out differently.
    A release is built in a new checkout, so this uses an empty store. The number of CPUs makes no difference.
    """
    options, extra = BUILDS[kind]
    out = BUILD / f'bench-{kind}' / name
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as store:
        subprocess.run(
            [str(BLOOD), 'build', '--db', store, *options, entry, '-o', str(out)],
            cwd=ROOT, env={'BLOOD_CC': LINKER, **os.environ, **extra}, check=True, stdout=subprocess.DEVNULL,
        )
    return out


def measure(case: Case, program: Path, runs: int, warmup: int = 3) -> float:
    """Median wall time in seconds."""
    tree = prepare(case, PROFILE)
    report = CACHE / 'hyperfine.json'
    subprocess.run(
        ['hyperfine', '-N', '-i', '--style', 'none', '--warmup', str(warmup), '--runs', str(runs),
         '--export-json', str(report), subprocess.list2cmdline([str(program), *case.args])],
        cwd=tree, env=environment(0), check=True, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    result = json.loads(report.read_text())['results'][0]
    # hyperfine 2 has another format.
    return result['median'] if 'median' in result else result['summary']['time_wall_clock']['median']


def show(seconds: float) -> str:
    return f'{seconds:.2f} s' if seconds >= 1 else f'{seconds * 1000:.2f} ms'


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('-k', metavar='TEXT', default='')
    parser.add_argument('--fresh', action='store_true', help='time the reference again')
    args = parser.parse_args()
    check_reference()
    (CACHE / 'home').mkdir(parents=True, exist_ok=True)
    programs = {}
    for kind in BUILDS:
        for name, entry in ENTRIES[PROFILE].items():
            programs[kind, name] = build_like_release(entry, kind, name)

    store = CACHE / 'bench.json'
    known = {} if args.fresh or not store.exists() else json.loads(store.read_text())
    print(f"{'scenario':22}{'python':>12}" + ''.join(f'{kind:>12}{"speedup":>10}' for kind in BUILDS))
    for title, case in SCENARIOS.items():
        if args.k not in title:
            continue
        if title not in known:
            program = reference_bin(PROFILE, case.program)
            # Django takes minutes, and its times vary by under 1%.
            runs = (1, 0) if title.startswith('django') else (10, 1)
            known[title] = measure(case, program, *runs)
            store.write_text(json.dumps(known, indent=2))
        python = known[title]
        cells = ''
        for kind in BUILDS:
            program = programs[kind, case.program]
            if execute(case, PROFILE, program) in reference(case, PROFILE):
                blood = measure(case, program, 50)
                cells += f'{show(blood):>12}{python / blood:>9.0f}x'
            else:
                cells += f'{"wrong":>12}{"-":>10}'
        print(f'{title:22}{show(python):>12}{cells}', flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
