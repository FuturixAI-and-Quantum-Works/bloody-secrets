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
import detect_secrets.core, bloody_secrets
def pytest_terminal_summary(terminalreporter):
    terminalreporter.write_line(f'STATUS {detect_secrets.__file__} {bloody_secrets.status()}')
'''


def run(python: str, own_log: bool, options: list) -> bool:
    packed = subprocess.run(['git', '-C', str(REF), 'archive', REF_SHA], check=True, capture_output=True).stdout
    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        with tarfile.open(fileobj=io.BytesIO(packed)) as tar:
            tar.extractall(root)
        # The package has to come from the wheel. But one test scans this file by its path in the repository.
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
            [python, '-m', 'pytest', '-q', '-W', 'ignore', '-p', 'no:cacheprovider', *options, 'tests'], cwd=root,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env={**os.environ, 'PYTHONSAFEPATH': '1'},
        ).stdout
    status = re.search(r'^STATUS (\S+) (.*)$', output, re.M)
    good = EXPECTED in output and status is not None and str(root) not in status[1]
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
    parser.add_argument('options', nargs='*', help='for pytest')
    args = parser.parse_args()
    return 0 if all([run(os.path.abspath(args.python), own_log, args.options) for own_log in (True, False)]) else 1


if __name__ == '__main__':
    sys.exit(main())
