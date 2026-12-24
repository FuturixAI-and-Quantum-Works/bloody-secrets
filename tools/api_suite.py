#!/usr/bin/env python3
"""Runs upstream's own tests against an installed bloody-secrets: `tools/api_suite.py --python VENV/bin/python`.

The Python needs the wheel with its extras, and TEST_PACKAGES. The tests run twice. As upstream wrote
them, every test replaces the `log` object of `detect_secrets`, so our package steps aside and upstream's code does
all the work. The second run leaves `log` alone unless a test asks for it. There the native library must have
worked, too.
"""
import argparse
import ast
import io
import os
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from refenv import REF
from refenv import REF_SHA

TEST_PACKAGES = ['pytest==7.4.3', 'responses==0.25.3', 'unidiff==0.7.5']
EXPECTED = '1033 passed, 6 xfailed'
REPLACED = '@pytest.fixture(autouse=True)\ndef mock_log()'
# At least this many calls must have gone through the library in the second run.
NATIVE = 90
CONFTEST = '''
import detect_secrets.core, sys
def pytest_terminal_summary(terminalreporter):
    ours = sys.modules.get('bloody_secrets')
    terminalreporter.write_line(f'STATUS {detect_secrets.__file__} {ours and ours.status()}')
'''


def ending(output: str) -> list:
    """How many tests passed and so on, and the names of those that failed."""
    counts = re.sub(r' in [\d.:() s]+$', '', output.strip().splitlines()[-1])
    return [counts, *sorted(re.findall(r'^(?:FAILED|ERROR) (\S+)', output, re.M))]


def run(python: str, own_log: bool, options: list, expected: list):
    """Whether the tests end as `expected`. Without that, how they end with the original."""
    packed = subprocess.run(['git', '-C', str(REF), 'archive', REF_SHA], check=True, capture_output=True).stdout
    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        with tarfile.open(fileobj=io.BytesIO(packed)) as tar:
            tar.extractall(root)
        # The package has to come from the wheel. But one test scans this file by its path in the repository.
        if expected:
            kept = root / 'detect_secrets/core/baseline.py'
            text = kept.read_text()
            subprocess.run(['rm', '-r', str(root / 'detect_secrets')], check=True)
            kept.parent.mkdir(parents=True)
            kept.write_text(text)
        (root / 'conftest.py').write_text(CONFTEST)
        if not own_log:
            conftest = root / 'tests/conftest.py'
            text = conftest.read_text()
            assert REPLACED in text
            conftest.write_text(text.replace(REPLACED, REPLACED.replace('(autouse=True)', '')))
        # Some tests list the files of the repository.
        for command in (['init', '-q'], ['add', '-A']):
            subprocess.run(['git', *command], cwd=root, check=True, stderr=subprocess.DEVNULL)
        output = subprocess.run(
            [python, '-m', 'pytest', '-q', '-rfE', '-W', 'ignore', '-p', 'no:cacheprovider', *options, 'tests'], cwd=root,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env={**os.environ, 'PYTHONSAFEPATH': '1'},
        ).stdout
    status = re.search(r'^STATUS (\S+) (.*)$', output, re.M)
    if not expected:
        found = re.search(r'(\d+) passed', ending(output)[0])
        # A run that didn't work is nothing to compare with.
        if not found or int(found[1]) < 1000:
            sys.exit(f'{output[-2500:]}\nthe original fails its own tests')
        return ending(output)
    good = ending(output) == expected and status is not None and str(root) not in status[1]
    if status:
        counts = ast.literal_eval(status[2])
        good = good and (own_log or counts['native'] + counts['mixed'] >= NATIVE)
    if not good:
        print(output[-2500:])
    print(f'{"ok" if good else "WRONG"}: {output.strip().splitlines()[-1]}; {status and status[2]}', flush=True)
    return good


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--python', required=True)
    parser.add_argument('--original', help='what this Python gets with the original is expected, not what we saw on Linux')
    parser.add_argument('options', nargs='*', help='for pytest')
    args = parser.parse_args()
    good = True
    for own_log in True, False:
        expected = [EXPECTED]
        if args.original:
            expected = run(os.path.abspath(args.original), own_log, args.options, [])
            print(f'the original: {"; ".join(expected)}', flush=True)
        good = run(os.path.abspath(args.python), own_log, args.options, expected) and good
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
