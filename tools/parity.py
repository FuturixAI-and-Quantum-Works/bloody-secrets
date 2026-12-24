#!/usr/bin/env python3
"""Run every case against the Python reference and the Blood port, and compare.

    tools/parity.py                 summary of every case
    tools/parity.py -k scan/yaml    cases whose name contains the text
    tools/parity.py --show          also print the first difference of each wrong case

Compared: exit status, stdout, stderr and every file the program changed. Ignored: the
`generated_at` time, stderr where the reference crashes with a Python traceback, and the order of files
in the log of a case that says so. Exits 0 when every selected case matches.
"""
import argparse
import dataclasses
import difflib
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
from pathlib import Path

from cases import Case
from cases import CASES
from refenv import build
from refenv import BUILD
from refenv import CACHE
from refenv import check_reference
from refenv import PATH
from refenv import REF
from refenv import REF_SHA
from refenv import reference_bin

NOT_PORTED = 70
# Seconds. The slowest case takes the reference about 20.
PATIENCE = 300
WORK = CACHE / 'work'
DJANGO = CACHE / 'corpus' / 'django'
ENTRIES = {
    'plain': {
        'detect-secrets': 'detect_secrets.main',
        'detect-secrets-hook': 'detect_secrets.pre_commit_hook.main',
    },
    'extras': {
        'detect-secrets': 'detect_secrets.extras.main',
        'detect-secrets-hook': 'detect_secrets.extras_hook.main',
    },
}
TIMESTAMP = re.compile(r'("generated_at": ")[^"]*(")')
# The first line of what `-v` logs about a file. The line about an ignored secret is always the same.
NEW_FILE = re.compile(r'^(?=\[scan\]\t(?:INFO\tChecking file: |WARNING\tUnable to open file: |INFO\tSkipping "(?!0" due to `1`\.$)))', re.M)
TRACEBACK = b'Traceback (most recent call last)'
CRASH = '<python traceback>'
# How often the original is asked again after it hung. It can when a scan of several files fails: `Pool.terminate`
# may kill a worker that holds the lock of the queue for results, and then waits for that lock forever. On a busy
# machine, 23 of 9,000 such scans hung, but none of 3,000 with one file and none of 5,000 that succeeded.
HANG_TRIES = 3
# Exceptions that the port reports in its own words, and what the original's says. All others are the same.
OWN_WORDS = (
    ('AttributeError: Not an Aho-Corasick automaton yet', r'AttributeError: Not an Aho-Corasick automaton yet: call add_word .*'),
    ('UnicodeEncodeError: a secret contains a lone surrogate', r"UnicodeEncodeError: 'utf-8' codec can't encode .* surrogates not allowed"),
    # The port doesn't know which exception it is.
    ('Exception: the original fails on this YAML', r'(?!re\.error)[\w.]+(: .*)?'),
    # Verification
    ('UnicodeError: label empty or too long',
     r"UnicodeError: label empty or too long\nencoding with 'idna' codec failed|urllib3\.exceptions\.LocationParseError: Failed to parse: .*"),
    ("UnicodeEncodeError: 'latin-1' codec can't encode a user name or password", r"UnicodeEncodeError: 'latin-1' codec can't encode .* ordinal not in range\(256\)"),
    ('UnicodeEncodeError: the name of the CA bundle', r"UnicodeEncodeError: 'utf-8' codec can't encode .*"),
    ('UnicodeDecodeError: .netrc is not UTF-8', r"UnicodeDecodeError: 'utf-8' codec can't decode .*"),
    ('UnicodeDecodeError: a Location header is not UTF-8', r"UnicodeDecodeError: 'utf-8' codec can't decode .*"),
    ('ValueError: min_level is not a valid VerifiedResult', r'ValueError: .* is not a valid VerifiedResult'),
    ("TypeError: Slack's answer is not an object", r'TypeError: (.* object is not subscriptable|.* indices must be integers.*)'),
    ('ValueError: Exceeds the limit (4300 digits) for integer string conversion', r'ValueError: Exceeds the limit \(4300 digits\) for integer string conversion: .*'),
    ('RecursionError: maximum recursion depth exceeded', r'RecursionError: maximum recursion depth exceeded .*'),
    ('ProtocolError: Connection broken: IncompleteRead', r"urllib3\.exceptions\.ProtocolError: \('Connection broken: IncompleteRead.*"),
    ('RuntimeError: Calling read(decode_content=False) is not supported', r'RuntimeError: Calling read\(decode_content=False\) is not supported after .*'),
)
# Lines of a traceback that custom code gets after the port's message.
PLACES = r'(?:  File "[^\n]*", line \d+(?:, in [^\n]*)?\n(?:    [^\n]*\n)*|  \[Previous line repeated \d+ more times?\]\n)*'
# A closed port, so neither side can send a test secret to a real service.
BLOCKED = 'http://127.0.0.1:9'


def environment(seed: int) -> dict:
    return {
        'PATH': PATH, 'HOME': str(CACHE / 'home'), 'LANG': 'C.UTF-8',
        'TERM': 'xterm', 'COLUMNS': '80', 'PYTHONHASHSEED': str(seed),
        'HTTP_PROXY': BLOCKED, 'HTTPS_PROXY': BLOCKED,
        'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CEILING_DIRECTORIES': str(CACHE),
    }


def prepare(case: Case, profile: str) -> Path:
    if case.tree == 'django':
        return DJANGO
    shutil.rmtree(WORK, ignore_errors=True)
    if case.tree == 'repo':
        subprocess.run(['git', 'clone', '-q', '--shared', str(REF), str(WORK)], check=True)
    else:
        WORK.mkdir(parents=True)
    env = {
        **environment(0),
        'REF': str(reference_bin(profile, 'detect-secrets')),
        'REF_HOOK': str(reference_bin(profile, 'detect-secrets-hook')),
    }
    for line in case.setup:
        subprocess.run(['bash', '-c', line], cwd=WORK, env=env, check=True)
    return WORK


class Hung(SystemExit):
    """A program didn't end. Unless caught, this ends the gate with its message."""


def exception(log: str) -> str:
    """The exception after the last traceback in `log`, with all its lines, but not where a syntax error is."""
    lines = log.rpartition(TRACEBACK.decode())[2].split('\n')[1:]
    while lines and lines[0].startswith(' '):
        del lines[0]
    return '\n'.join(lines).rstrip('\n')


def failed_in_worker(log: str) -> bool:
    """Whether the original's scan of several files failed in a worker, the only time it can hang."""
    return 'multiprocessing.pool.RemoteTraceback:' in log.rpartition(TRACEBACK.decode())[0]


def names(log: str, raised: str, bare: bool) -> bool:
    """Whether the port's `log` ends with its message for exactly the exception `raised`, and has no other message.

    The scan writes `detect-secrets: 'FILE': EXCEPTION`. With custom code, for which `bare` must be true, Python
    scans and writes `detect-secrets: EXCEPTION`, then where in the code that was. `EXCEPTION` is the last line of
    the original's traceback in full, or what `OWN_WORDS` has for it.
    """
    before, *said = re.split(r'^detect-secrets: ', log, flags=re.M)
    address = re.compile(r'\b0x[0-9a-f]+')
    words = [address.sub('0x', raised), *(ours for ours, theirs in OWN_WORDS if re.fullmatch(theirs, raised, re.S))]
    text = f'(?:{"|".join(map(re.escape, words))})'
    forms = [rf'(?:\'[^\n]*\'|"[^\n]*"): {text}\n', *([rf'{text}\n{PLACES}'] if bare else [])]
    return bool(raised) and len(said) == 1 and any(re.fullmatch(form, address.sub('0x', said[0])) for form in forms)


def snapshot(tree: Path) -> dict:
    """Digest of every file outside `.git`, keyed by path."""
    files = {}
    for folder, folders, names in os.walk(tree):
        if '.git' in folders:
            folders.remove('.git')
        for name in names:
            path = Path(folder, name)
            if path.is_file() and not path.is_symlink():
                files[str(path.relative_to(tree))] = path.read_bytes()
    return files


def unordered(log: str, how: str) -> str:
    """Puts the parts of a log that have no order of their own into one. See `Case.log`."""
    if how == 'lines':
        return ''.join(sorted(log.splitlines(keepends=True)))
    if how == 'files':
        start, *files = NEW_FILE.split(log)
        return start + ''.join(sorted(files))
    return log


def execute(case: Case, profile: str, program: Path, seed: int = 0) -> dict:
    tree = prepare(case, profile)
    before = {} if case.tree == 'django' else snapshot(tree)
    # In a session of its own, so that its workers go too if it has to be stopped.
    process = subprocess.Popen(
        [str(program), *case.args], cwd=tree, env=environment(seed), start_new_session=True,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        stdout, stderr = process.communicate(case.stdin.encode(), PATIENCE)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.communicate()
        raise Hung(f'{case.name}: {program} was still running after {PATIENCE} s') from None
    result = subprocess.CompletedProcess(case.args, process.returncode, stdout, stderr)
    after = {} if case.tree == 'django' else snapshot(tree)

    def text(data: bytes) -> str:
        return TIMESTAMP.sub(r'\1\2', data.decode('utf-8', 'backslashreplace'))

    return {
        'status': result.returncode,
        'stdout': text(result.stdout),
        'stderr': CRASH if TRACEBACK in result.stderr else unordered(text(result.stderr), case.log),
        'files': {
            path: text(after[path]) if path in after else None
            for path in sorted({*before, *after})
            if '__pycache__' not in path and before.get(path) != after.get(path)
        },
    }


def patiently(case: Case, profile: str, program: Path, seed: int) -> dict:
    """What the reference does. It can hang by chance, see `HANG_TRIES`. The port gets no second try."""
    for _ in range(HANG_TRIES):
        try:
            return execute(case, profile, program, seed)
        except Hung as error:
            print(f'{error}. Trying again.', file=sys.stderr)
    return execute(case, profile, program, seed)


def reference(case: Case, profile: str) -> list:
    """Every distinct outcome the reference gives. Cached, because the reference never changes."""
    # Without the field for most cases, so that adding it kept their results.
    fields = [v for k, v in dataclasses.asdict(case).items() if k != 'log' or v]
    key = json.dumps([REF_SHA, profile, fields, environment(0), 3])
    cached = CACHE / 'reference' / f'{hashlib.sha256(key.encode()).hexdigest()}.json'
    if cached.exists():
        return json.loads(cached.read_text())
    program = reference_bin(profile, case.program)
    outcomes = []
    # Two seeds are enough to notice a case that ought to be marked `unstable`.
    for seed in range(24 if case.unstable else 2):
        outcome = patiently(case, profile, program, seed)
        if outcome not in outcomes:
            outcomes.append(outcome)
    if len(outcomes) > 1 and not case.unstable:
        sys.exit(f'{case.name}: the reference is not deterministic; mark it unstable\n'
                 + difference(outcomes[0], outcomes[1]))
    cached.parent.mkdir(parents=True, exist_ok=True)
    cached.write_text(json.dumps(outcomes))
    return outcomes


def difference(want: dict, got: dict) -> str:
    for part in ('status', 'stderr', 'stdout', 'files'):
        if want[part] != got[part]:
            as_lines = [
                value.splitlines() if isinstance(value, str)
                else json.dumps(value, indent=1).splitlines()
                for value in (want[part], got[part])
            ]
            diff = list(difflib.unified_diff(*as_lines, 'reference', 'blood', lineterm='', n=1))
            return '\n'.join([f'  {part} differs'] + [f'    {line}' for line in diff[:20]])
    return ''


def verdict(case: Case, profile: str) -> tuple:
    outcomes = reference(case, profile)
    got = execute(case, profile, BUILD / profile / case.program)
    if outcomes[0]['stderr'] == CRASH and got['stderr']:
        got['stderr'] = CRASH
    if got in outcomes:
        return 'same', ''
    if got['status'] == NOT_PORTED:
        return 'missing', ''
    return 'WRONG', difference(outcomes[0], got)


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument('-k', metavar='TEXT', default='', help='only cases whose name has TEXT')
    parser.add_argument('--profile', choices=['plain', 'extras'], default='plain')
    parser.add_argument('--show', action='store_true', help='print differences')
    parser.add_argument('--allow-missing', action='store_true',
                        help='fail only on wrong output, not on unported cases')
    parser.add_argument('--reference-only', action='store_true', help='fill the cache and stop')
    args = parser.parse_args()
    check_reference()
    (CACHE / 'home').mkdir(parents=True, exist_ok=True)

    selected = [c for c in CASES if args.k in c.name and args.profile in c.profiles]
    if not selected:
        sys.exit('no such case')
    if args.reference_only:
        for case in selected:
            first = reference(case, args.profile)
            print(f"{case.name:34} status {first[0]['status']}, "
                  f"{len(first[0]['stdout'])} chars, {len(first[0]['files'])} file(s) changed, "
                  f'{len(first)} outcome(s)')
        return 0

    for name, entry in ENTRIES[args.profile].items():
        build(entry, f'{args.profile}/{name}')
    counts = {'same': 0, 'missing': 0, 'WRONG': 0}
    for case in selected:
        result, detail = verdict(case, args.profile)
        counts[result] += 1
        print(f'{result:8} {case.name}')
        if args.show and detail:
            print(detail)
    print(f"\n{args.profile}: {counts['same']}/{len(selected)} same, "
          f"{counts['missing']} missing, {counts['WRONG']} wrong")
    accepted = counts['same'] + (counts['missing'] if args.allow_missing else 0)
    return 0 if accepted == len(selected) else 1


if __name__ == '__main__':
    sys.exit(main())
