"""The scenarios of `tools/bench.py --api`. It runs this file in both Pythons.

    PYTHON tools/api_bench.py SCENARIO DJANGO CORPUS

prints the best time of one call in seconds, and a hash of what the calls found.
"""
import hashlib
import json
import os
import sys
import time

START = time.perf_counter()
import detect_secrets  # noqa: E402
IMPORTED = time.perf_counter() - START

from detect_secrets.core.scan import scan_file  # noqa: E402
from detect_secrets.core.scan import scan_line  # noqa: E402
from detect_secrets.settings import default_settings  # noqa: E402
from detect_secrets.settings import transient_settings  # noqa: E402

CUSTOM = '''
import re
from detect_secrets.plugins.base import RegexBasedDetector


class ShoutDetector(RegexBasedDetector):
    secret_type = 'Shout'
    denylist = [re.compile(r'[A-Z]{12,}!')]
'''


def facts(secrets) -> list:
    return [[s.filename, s.type, s.secret_hash, s.line_number] for s in secrets]


def collect(names: list, workers=None) -> list:
    secrets = detect_secrets.SecretsCollection()
    secrets.scan_files(*names, num_processors=workers)
    return facts(secret for _, secret in secrets)


def files(folder: str) -> list:
    return sorted(os.path.join(at, name) for at, _, names in os.walk(folder) for name in names if '.git' not in at)


def best(work, least: float = .3) -> tuple:
    """Repeats `work` for a while. The first call loads plugins and the like, and doesn't count if there are more."""
    found, times, start = work(), [], time.perf_counter()
    while time.perf_counter() - start < least or len(times) < 3:
        before = time.perf_counter()
        found = work()
        times.append(time.perf_counter() - before)
    return min(times), found


def once(work) -> tuple:
    before = time.perf_counter()
    found = work()
    return time.perf_counter() - before, found


def main() -> None:
    scenario, django, folder = sys.argv[1:]
    os.chdir(folder)
    with open('small.py', 'w') as f:
        f.write("import os\n\npassword = 'hunter2xQz9'\n")
    with open('many.py', 'w') as f:
        f.writelines(f"password_{i} = 'hunter{i}xQz{i * 7}'\n" for i in range(5000))
    with open('custom.py', 'w') as f:
        f.write(CUSTOM)

    # Listing them is the caller's work.
    names = files(django) if scenario.startswith('django') else []
    if scenario == 'import':
        took, found = IMPORTED, []
    else:
        settings = default_settings()
        if scenario == 'custom':
            settings = transient_settings({
                'plugins_used': [{'name': 'KeywordDetector'}, {'name': 'AWSKeyDetector'},
                                 {'name': 'ShoutDetector', 'path': f'file://{folder}/custom.py'}],
            })
        with settings:
            took, found = {
                'first': lambda: once(lambda: facts(scan_file('small.py'))),
                'line': lambda: best(lambda: facts(scan_line('nothing to see here'))),
                'secret': lambda: best(lambda: facts(scan_line("password = 'hunter2xQz9'"))),
                'small': lambda: best(lambda: facts(scan_file('small.py'))),
                'large': lambda: best(lambda: facts(scan_file(f'{django}/django/db/models/query.py'))),
                'many': lambda: best(lambda: list(scan_file('many.py'))),
                'custom': lambda: best(lambda: facts(scan_file(f'{django}/django/db/models/query.py'))),
                'django': lambda: once(lambda: collect(names)),
                'django2': lambda: best(lambda: collect(names)),
                'django1': lambda: once(lambda: collect(names, 1)),
            }[scenario]()
    if scenario == 'many':
        found = facts(found)
    print(json.dumps([took, len(found), hashlib.sha256(json.dumps(sorted(found)).encode()).hexdigest()]))


if __name__ == '__main__':
    main()
