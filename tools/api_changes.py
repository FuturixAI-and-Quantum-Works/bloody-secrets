#!/usr/bin/env python3
"""Changes the settings in the middle of a scan, in every way listed here, with an installed bloody-secrets and with
the original: `.venv-extras/bin/python tools/api_changes.py --ours PYTHON [--seeds 0 1 ...]`.

Two changes are made one after the other, together or a secret apart, after each of the first secrets of a scan.
Upstream's order of the secrets in a line depends on how Python hashes text, so this is done for several hash seeds.
`tools/api_gate.py --settings` tries more kinds of programs, but only at random.
"""
import argparse
import os
import re
import subprocess
import sys
import tempfile
from itertools import product

from detect_secrets.core.plugins import initialize
from detect_secrets.core.scan import get_filters
from detect_secrets.core.scan import get_plugins
from detect_secrets.core.scan import scan_diff
from detect_secrets.core.scan import scan_file
from detect_secrets.core.scan import scan_for_allowlisted_secrets_in_file
from detect_secrets.core.scan import scan_line
from detect_secrets.plugins.base import BasePlugin
from detect_secrets.settings import get_settings
from detect_secrets.settings import transient_settings

LINES = [
    "password = 'aabbaabbccdd' or 'Zk93jfLq0PxvR7tYw2'",
    'nothing here',
    "secret = 'abcabcab'; url = 'https://me:hunter2xQz9@example.com'",
    "token = '0123456789abcdef0123' # 10.1.2.3 and 8.8.4.4",
    "password = 'x1y2z3x1y2z3'",
]
NAMES = ['KeywordDetector', 'Base64HighEntropyString', 'HexHighEntropyString', 'BasicAuthDetector', 'IPPublicDetector']


def limits(limit: float) -> None:
    for plugin in get_plugins():
        if hasattr(plugin, 'entropy_limit'):
            plugin.entropy_limit = limit


def another(name: str, at: int, limit: float = None) -> None:
    plugin = initialize.from_plugin_classname(name)
    if limit is not None:
        plugin.entropy_limit = limit
    get_plugins().insert(at, plugin)


def deny(pattern: str) -> None:
    for plugin in get_plugins():
        if type(plugin).__name__ in ('BasicAuthDetector', 'IPPublicDetector'):
            plugin.denylist = [re.compile(pattern)]


def exclude(pattern: str) -> None:
    get_settings().filters['detect_secrets.filters.regex.should_exclude_secret'] = {'pattern': [pattern]}


class Raises(BasePlugin):
    secret_type = 'Raises'

    def __init__(self, error) -> None:
        self.error = error

    def analyze_string(self, string):
        raise self.error


CHANGES = {
    'nothing': lambda: None,
    'clear plugins': lambda: get_plugins.cache_clear(),
    'clear filters': lambda: get_filters.cache_clear(),
    'clear settings': lambda: get_settings.cache_clear(),
    'limit 0': lambda: limits(0),
    'limit 8': lambda: limits(8),
    'deny a word': lambda: deny('nothing'),
    'deny all': lambda: deny('.+'),
    'reverse': lambda: get_plugins().reverse(),
    'remove first': lambda: get_plugins().pop(0),
    'remove last': lambda: get_plugins().pop(),
    'empty': lambda: get_plugins().clear(),
    'second base64, 1': lambda: another('Base64HighEntropyString', 0, 1),
    'second base64, 8': lambda: another('Base64HighEntropyString', 0, 8),
    'second keyword': lambda: another('KeywordDetector', 9),
    'limit in settings': lambda: get_settings().plugins['Base64HighEntropyString'].update(limit=1),
    'disable plugin': lambda: get_settings().disable_plugins('KeywordDetector'),
    'exclude': lambda: exclude('abc'),
    'disable filter': lambda: get_settings().disable_filters('detect_secrets.filters.heuristic.is_sequential_string'),
    'no filters': lambda: get_filters().clear(),
    # `scan_file` takes one of these for an error of the file.
    'OSError': lambda: get_plugins().append(Raises(OSError('mine'))),
    'ValueError': lambda: get_plugins().insert(0, Raises(ValueError('mine'))),
    'throw OSError': lambda secrets: secrets.throw(FileNotFoundError('mine')),
    'throw ValueError': lambda secrets: secrets.throw(ValueError('mine')),
}


def added() -> str:
    return ''.join(f'+{line}\n' for line in LINES)


# With 1, 11, 20 and 29, hashes collide so that a set changes its order when it is copied.
SEEDS = [0, 1, 11, 20, 29]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--ours', help='a Python with bloody-secrets')
    parser.add_argument('--seeds', type=int, nargs='+', default=SEEDS)
    parser.add_argument('--print', action='store_true', help='only print what the scans of this Python find')
    args = parser.parse_args()
    if args.print:
        scan_all()
        return 0
    if not args.ours:
        parser.error('--ours is missing')
    wrong = 0
    for seed in args.seeds:
        texts = []
        for python in sys.executable, args.ours:
            done = subprocess.run(
                [python, os.path.abspath(__file__), '--print'], env={**os.environ, 'PYTHONHASHSEED': str(seed)},
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            if done.returncode:
                print(f'{python} failed: {done.stderr[-3000:]}')
                return 1
            # What a program would see besides the results: what was logged.
            texts.append((done.stdout.splitlines(), done.stderr.splitlines()))
        (theirs, their_log), (ours, our_log) = texts
        if 'bloody_secrets: False' not in theirs[0] or 'bloody_secrets: True' not in ours[0]:
            print(f'not the original against bloody-secrets: {theirs[0]}, {ours[0]}')
            return 1
        pairs = [(a, b) for a, b in zip(theirs[1:], ours[1:]) if a != b]
        for a, b in pairs[:5]:
            print(f'WRONG\n  original {a[:600]}\n  ours     {b[:600]}')
        bad = len(pairs) + abs(len(theirs) - len(ours)) + (their_log != our_log)
        print(f'hash seed {seed}: {len(theirs) - 1} scans, {bad} wrong{", another log" * (their_log != our_log)}', flush=True)
        wrong += bad
    return 1 if wrong else 0


def scan_all() -> None:
    print('bloody_secrets:', 'bloody_secrets' in sys.modules)
    config = {
        'plugins_used': [
            {'name': name, **({'limit': 3} if name.endswith('String') else {})} for name in NAMES
        ],
        'filters_used': [
            {'path': 'detect_secrets.filters.heuristic.is_sequential_string'},
            {'path': 'detect_secrets.filters.heuristic.is_potential_uuid'},
        ],
    }
    with tempfile.TemporaryDirectory() as folder:
        os.chdir(folder)
        with open('a.txt', 'w') as f:
            f.write('\n'.join(LINES) + '\n')
        with open('allowed.txt', 'w') as f:
            f.write(''.join(f'{line} # pragma: allowlist secret\n' for line in LINES))
        diff = f'diff --git a/b.txt b/b.txt\n--- a/b.txt\n+++ b/b.txt\n@@ -0,0 +1,{len(LINES)} @@\n' + added()
        scans = {
            'file': lambda: scan_file('a.txt'),
            'allowlisted': lambda: scan_for_allowlisted_secrets_in_file('allowed.txt'),
            'diff': lambda: scan_diff(diff),
            'line': lambda: scan_line(LINES[0]),
        }
        for (scan, start), at, gap, first, second in product(scans.items(), range(4), (0, 1), CHANGES, CHANGES):
            if gap and 'nothing' in (first, second):
                continue
            found, changes = [], {at: [first], at + gap: [second]} if gap else {at: [first, second]}
            with transient_settings(config):
                try:
                    # At 0, the generator is there but hasn't started.
                    secrets = start()
                    while True:
                        for change in changes.pop(len(found), ()):
                            CHANGES[change](*[secrets] * change.startswith('throw'))
                        secret = next(secrets)
                        found.append(f'{secret.type} {secret.line_number} {secret.secret_value}')
                except StopIteration:
                    pass
                except Exception as error:
                    found.append(repr(error))
            print(scan, at, gap, first, second, found, sep=' | ')
        os.chdir('/')


if __name__ == '__main__':
    sys.exit(main())
