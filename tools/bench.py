#!/usr/bin/env python3
"""Time the port against the Python reference. Use `-k TEXT` to pick scenarios.

A speedup is printed only for scenarios whose output matches the reference: a fast wrong
answer is not a result. Reference times are cached in .cache/bench.json; `--fresh` redoes them.
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path

from cases import Case
from cases import CASES
from parity import environment
from parity import ENTRIES
from parity import prepare
from parity import verdict
from refenv import build
from refenv import BUILD
from refenv import CACHE
from refenv import check_reference
from refenv import reference_bin

PROFILE = 'plain'
BY_NAME = {case.name: case for case in CASES}
SCENARIOS = {
    'startup': BY_NAME['cli/version'],
    'one string': BY_NAME['string/aws'],
    'hook, one file': BY_NAME['hook/secret'],
    'detect-secrets repo': BY_NAME['scan/repo'],
    'django': BY_NAME['scan/django'],
    'django, one core': Case('scan/django-one-core', ('-c', '1', 'scan', '-n'), tree='django'),
}


def measure(case: Case, program: Path, runs: int, warmup: int = 3) -> float:
    """Mean wall time in seconds."""
    tree = prepare(case, PROFILE)
    report = CACHE / 'hyperfine.json'
    subprocess.run(
        ['hyperfine', '-N', '-i', '--style', 'none', '--warmup', str(warmup), '--runs', str(runs),
         '--export-json', str(report), subprocess.list2cmdline([str(program), *case.args])],
        cwd=tree, env=environment(0), check=True, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return json.loads(report.read_text())['results'][0]['mean']


def show(seconds: float) -> str:
    return f'{seconds:.2f} s' if seconds >= 1 else f'{seconds * 1000:.2f} ms'


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('-k', metavar='TEXT', default='')
    parser.add_argument('--fresh', action='store_true', help='time the reference again')
    args = parser.parse_args()
    check_reference()
    (CACHE / 'home').mkdir(parents=True, exist_ok=True)
    for name, entry in ENTRIES[PROFILE].items():
        build(entry, f'{PROFILE}/{name}')

    store = CACHE / 'bench.json'
    known = {} if args.fresh or not store.exists() else json.loads(store.read_text())
    print(f"{'scenario':22}{'python':>12}{'1000x means':>14}{'blood':>12}{'speedup':>10}")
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
        result, _ = verdict(case, PROFILE)
        if result == 'same':
            blood = measure(case, BUILD / PROFILE / case.program, 50)
            cells = f'{show(blood):>12}{python / blood:>9.0f}x'
        else:
            cells = f'{result.lower():>12}{"-":>10}'
        print(f'{title:22}{show(python):>12}{show(python / 1000):>14}{cells}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
