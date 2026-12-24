#!/usr/bin/env python3
"""Changes the settings in the middle of a scan, in every way listed here: `PYTHON tools/api_changes.py > out`.

Two changes are made one after the other, together or a secret apart, after each of the first secrets of a scan. Run it
with the original and with an installed bloody-secrets. Both must print the same. `tools/api_gate.py --settings` tries
more kinds of programs, but only at random.
"""
import os
import re
import tempfile
from itertools import product

from detect_secrets.core.plugins import initialize
from detect_secrets.core.scan import get_filters
from detect_secrets.core.scan import get_plugins
from detect_secrets.core.scan import scan_diff
from detect_secrets.core.scan import scan_file
from detect_secrets.core.scan import scan_for_allowlisted_secrets_in_file
from detect_secrets.core.scan import scan_line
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
}


def added() -> str:
    return ''.join(f'+{line}\n' for line in LINES)


def main() -> None:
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
                            CHANGES[change]()
                        secret = next(secrets)
                        found.append(f'{secret.type} {secret.line_number} {secret.secret_value}')
                except StopIteration:
                    pass
                except Exception as error:
                    found.append(repr(error))
            print(scan, at, gap, first, second, found, sep=' | ')
        os.chdir('/')


if __name__ == '__main__':
    main()
