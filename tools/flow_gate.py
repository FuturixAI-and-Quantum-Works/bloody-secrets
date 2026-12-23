#!/usr/bin/env python3
"""Compare whole runs of the scan and hook commands, for the paths `cases.py` leaves out.

    tools/flow_gate.py [--profile plain|extras] [-k TEXT] [--show]

Uses `parity.py`'s comparison: exit status, stdout, stderr and changed files. The files scanned
hold tokens that few filters care about, so a difference points at the command, not at a detector.
"""
import argparse
import sys

import parity
from cases import Case

AWS = 'AKIA' + 'IOSFODNN7EXAMPLE'
AWS2 = 'AKIA' + 'Z' * 16
GITHUB = 'ghp_' + 'wWPw5k4aXcaT4fNP0UcnZwJUVFk6LO0pINUx'
HOOK = 'detect-secrets-hook'
START = (
    'git init -q . && git config user.email a@example.com && git config user.name a',
    f"mkdir -p sub && echo \"x = '{AWS}'\" > a.py && echo \"y = '{GITHUB}'\" > sub/b.py && echo ok > clean.py",
    f"echo \"z = '{GITHUB}'  # pragma: allowlist secret\" > allowed.py",
    'git add .',
)
BASE = (*START, '$REF scan -n > b.json', 'git add .', 'git commit -qm x')
EDIT = ("python3 - <<'E'\nimport json\nb = json.load(open('b.json'))\n%s\n"
        "json.dump(b, open('b.json', 'w'), indent=2)\nE\ngit add .")
OLD = EDIT % (
    "b['version'] = '0.14.3'\nb['word_list'] = {'file': None, 'hash': None}\n"
    "b['exclude'] = {'files': 'nothing', 'lines': None}\ndel b['filters_used']\n"
    "b['plugins_used'] = [{'name': 'AWSKeyDetector'}, {'name': 'GitHubTokenDetector'}]")
NEW = EDIT % "b['version'] = '9.0.0'"
MOVED = "sed -i '1i # first' a.py"
GONE = 'echo nothing > a.py'


def scan(name: str, *args: str, setup=START, **kwargs) -> Case:
    return Case(f'scan/{name}', ('scan', *args), tree='empty', setup=setup, **kwargs)


def hook(name: str, *args: str, setup=BASE, **kwargs) -> Case:
    return Case(f'hook/{name}', args, program=HOOK, tree='empty', setup=setup, **kwargs)


B = ('--baseline', 'b.json')
CASES = [
    scan('git', '-n'),
    scan('slim', '-n', '--slim'),
    scan('one-file', '-n', 'a.py'),
    scan('clean-file', '-n', 'clean.py'),
    scan('missing-file', '-n', 'nope'),
    scan('no-paths-match', '-n', 'nope', 'nope2'),
    scan('limits', '-n', '--base64-limit', '5', '--hex-limit', '2.5', 'a.py'),
    scan('zero-limit', '-n', '--base64-limit', '0', 'a.py'),
    scan('disabled', '-n', '--disable-plugin', 'AWSKeyDetector', '--disable-plugin', 'KeywordDetector'),
    scan('list-plugins', '--list-all-plugins', '--disable-plugin', 'AWSKeyDetector'),
    scan('list-plugins-of-baseline', '--list-all-plugins', *B, setup=(*BASE, OLD)),
    scan('force-plugins', '-n', *B, '--force-use-all-plugins', setup=(*BASE, OLD)),
    scan('update-unchanged', '-n', *B, setup=BASE),
    scan('update-moved', '-n', *B, setup=(*BASE, MOVED)),
    scan('update-gone', '-n', *B, setup=(*BASE, GONE)),
    scan('update-old', '-n', *B, setup=(*BASE, OLD)),
    scan('update-new', '-n', *B, setup=(*BASE, NEW)),
    scan('update-slim', '-n', '--slim', *B, setup=BASE),
    scan('update-keeps-mode', '-n', *B, setup=(*BASE, 'mv b.json real.json; ln -s real.json b.json')),
    scan('update-labelled', '-n', *B, setup=(*BASE, EDIT % "b['results']['sub/b.py'][0]['is_secret'] = False")),
    scan('empty-baseline-file', '-n', *B, setup=(*START, ': > b.json')),
    scan('bad-exclude-lines', '-n', '--exclude-lines', '('),
    scan('no-plugins-in-baseline', '-n', *B, setup=(*BASE, EDIT % "b['plugins_used'] = []")),
    scan('unverifiable', 'sub/b.py'),
    scan('unverifiable-clean', 'clean.py'),
    scan('only-verified-unverifiable', '--only-verified', 'sub/b.py'),
    scan('verifiable', 'a.py'),
    scan('string', '-n', '--string', AWS),
    scan('string-clean', '-n', '--string', 'hello'),
    scan('string-empty', '-n', '--string', '', 'a.py'),
    scan('string-unverifiable', '--disable-plugin', 'KeywordDetector', '--string', GITHUB),
    scan('string-only-verified', '--only-verified', '--string', GITHUB),
    scan('string-stdin', '-n', '--string', stdin=f'{GITHUB}\r\nmore\n'),
    scan('string-stdin-empty', '-n', '--string'),
    scan('string-stdin-blank', '-n', '--string', stdin='\nmore\n'),
    scan('string-allowlisted', '-n', '--string', f'{AWS} # pragma: allowlist secret'),
    scan('string-over-list', '-n', '--string', AWS, '--only-allowlisted'),
    scan('allowlisted', '-n', '--only-allowlisted'),
    scan('allowlisted-one', '-n', '--only-allowlisted', 'allowed.py'),
    scan('allowlisted-none', '-n', '--only-allowlisted', 'clean.py'),
    scan('allowlisted-empty-file', '-n', '--only-allowlisted', 'e.py', setup=(*START, ': > e.py; git add .')),
    scan('allowlisted-slim', '-n', '--only-allowlisted', '--slim'),
    scan('allowlisted-baseline', '-n', '--only-allowlisted', *B, setup=BASE),
    hook('nothing', '-n'),
    hook('clean', '-n', 'clean.py'),
    hook('found', '-n', 'a.py', 'sub/b.py'),
    hook('found-json', '-n', '--json', 'a.py', 'sub/b.py'),
    hook('missing-file', '-n', 'nope'),
    hook('known', '-n', *B, 'a.py', 'sub/b.py'),
    hook('known-moved', '-n', *B, 'a.py', setup=(*BASE, MOVED)),
    hook('known-moved-json', '-n', '--json', *B, 'a.py', setup=(*BASE, MOVED)),
    hook('known-gone', '-n', *B, 'a.py', setup=(*BASE, GONE)),
    hook('known-deleted', '-n', *B, 'sub/b.py', setup=(*BASE, 'rm a.py')),
    hook('new-secret', '-n', *B, 'a.py', setup=(*BASE, f"echo \"w = '{AWS2}'\" >> a.py")),
    hook('unstaged', '-n', *B, 'a.py', setup=(*BASE, 'echo >> b.json')),
    hook('unstaged-other', '-n', *B, 'clean.py', setup=(*BASE, 'echo >> clean.py')),
    hook('unstaged-dot-slash', '-n', '--baseline', './b.json', 'clean.py', setup=(*BASE, 'echo >> b.json')),
    hook('no-repository', '-n', *B, 'a.py', setup=(*BASE, 'rm -rf .git')),
    hook('empty-baseline', '-n', *B, 'clean.py',
         setup=(*START, '$REF scan -n clean.py > b.json', 'git add .', 'echo >> b.json')),
    hook('empty-baseline-found', '-n', *B, 'a.py', setup=(*START, '$REF scan -n clean.py > b.json')),
    hook('no-baseline-file', '-n', '--baseline', 'nope', 'a.py'),
    hook('old', '-n', *B, 'a.py', setup=(*BASE, OLD)),
    hook('old-moved', '-n', *B, 'a.py', setup=(*BASE, OLD, MOVED)),
    hook('old-found', '-n', *B, 'a.py', setup=(*BASE, OLD, f"echo \"w = '{AWS2}'\" >> a.py")),
    hook('new', '-n', *B, 'a.py', setup=(*BASE, NEW)),
    hook('unverifiable', 'sub/b.py'),
    hook('only-verified', '--only-verified', 'sub/b.py'),
    hook('verifiable', 'a.py'),
]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--profile', choices=['plain', 'extras'], default='plain')
    parser.add_argument('-k', metavar='TEXT', default='')
    parser.add_argument('--show', action='store_true')
    args = parser.parse_args()
    parity.check_reference()
    (parity.CACHE / 'home').mkdir(parents=True, exist_ok=True)
    for name, entry in parity.ENTRIES[args.profile].items():
        parity.build(entry, f'{args.profile}/{name}')
    counts = {'same': 0, 'missing': 0, 'WRONG': 0}
    for case in CASES:
        if args.k in case.name:
            result, detail = parity.verdict(case, args.profile)
            counts[result] += 1
            print(f'{result:8} {case.name}')
            if args.show and detail:
                print(detail)
    print(f"{args.profile}: {counts['same']} same, {counts['missing']} missing, {counts['WRONG']} wrong")
    return 1 if counts['WRONG'] else 0


if __name__ == '__main__':
    sys.exit(main())
