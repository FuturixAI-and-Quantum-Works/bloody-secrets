"""Runs the programs that `api_gate.py` makes, with whatever `detect_secrets` is installed: its worker.

    python tools/api_run.py SAMPLES FOLDER < CASES > RESULTS

A case is a line of JSON with `files` and a `program`. Each runs in a forked process and a new folder in FOLDER. The result
is what the program passed to `show`, with everything it logged or printed on the way, and the state it left.
Works with Python 3.8 and up, and needs no network: there must be none.
"""
import contextlib
import io
import itertools
import json
import logging
import multiprocessing
import os
import re
import shutil
import signal
import sys
import threading
import traceback
from types import GeneratorType
from unittest import mock

import detect_secrets.main
import detect_secrets.pre_commit_hook
import requests
from detect_secrets import audit
from detect_secrets import filters
from detect_secrets import plugins
from detect_secrets import SecretsCollection
from detect_secrets import settings
from detect_secrets.core import baseline
from detect_secrets.core import scan
from detect_secrets.core import secrets_collection
from detect_secrets.core.log import log
from detect_secrets.core import plugins as plugins_core
from detect_secrets.core.plugins.util import get_mapping_from_secret_type_to_class
from detect_secrets.core.potential_secret import PotentialSecret
from detect_secrets.core.scan import scan_diff
from detect_secrets.core.scan import scan_file
from detect_secrets.core.scan import scan_for_allowlisted_secrets_in_diff
from detect_secrets.core.scan import scan_for_allowlisted_secrets_in_file
from detect_secrets.core.scan import scan_line
from detect_secrets.settings import cache_bust
from detect_secrets.settings import configure_settings_from_baseline
from detect_secrets.settings import default_settings
from detect_secrets.settings import get_filters
from detect_secrets.settings import get_plugins
from detect_secrets.settings import get_settings
from detect_secrets.settings import transient_settings

TIMEOUT = 120
OUT = []
SAID = io.StringIO()


# What a program sees

def behind(error) -> list:
    """What a traceback shows above this error: the errors that led to it, also in another process."""
    found = []
    while len(found) < 9:
        text = getattr(error.__cause__, 'tb', None)
        if text:
            found.append(re.findall(r'^(?:[\w.]*Error|[\w.]*Exception|[\w.]*\bUnsure|[\w.]*\bRefused)\b|^(?:During|The above).*', text, re.M))
        error = error.__cause__ or error.__context__
        if error is None:
            break
        found.append(type(error).__name__)
    return found


def plain(value):
    """Something JSON can hold, which is equal only for equal results in the same order."""
    if isinstance(value, PotentialSecret):
        return ['secret', *(repr(vars(value).get(name, 'nothing')) for name in (
            'type', 'filename', 'secret_value', 'secret_hash', 'line_number', 'is_secret', 'is_verified',
        )), sorted(vars(value))]
    if isinstance(value, SecretsCollection):
        # The processes of `scan_files` end in any order.
        return ['collection', repr(value.root), [
            [name, sorted(map(plain, value.data[name]), key=repr)] for name in sorted(value.data)
        ]]
    if isinstance(value, (GeneratorType, map, filter)):
        items = []
        try:
            for item in value:
                items.append(plain(item))
        except Exception as error:
            items.append(plain(error))
        return ['generator', in_order(items)]
    if isinstance(value, BaseException):
        return ['error', type(value).__name__, str(value), *behind(value)]
    if isinstance(value, dict):
        return ['dict', [[repr(key), plain(item)] for key, item in value.items()]]
    if isinstance(value, (set, frozenset)):
        return ['set', sorted((plain(item) for item in value), key=repr)]
    if isinstance(value, (list, tuple)):
        return [type(value).__name__, [plain(item) for item in value]]
    if isinstance(value, float):
        return repr(value)
    if value is None or isinstance(value, (str, int, bool)):
        return value
    return f'{type(value).__name__}'


def in_order(items: list) -> list:
    """Upstream's plugins return a set for each line, whose order Python picks anew for every process."""
    out = []
    for _, group in itertools.groupby(items, lambda i: i[1:3] + i[5:6] if isinstance(i, list) else i):
        out += sorted(group, key=repr)
    return out


def step(found, taken: list):
    """The next item of a generator, of which `in_order` leaves open which it is. `taken` collects them."""
    item = next(found, None)
    if item is None:
        return None
    taken.append(item)
    return [item.type, item.filename, item.line_number]


def show(action, parallel: bool = False) -> None:
    """Notes what `action` returns or raises. If it does things in `parallel`, they can log in any order."""
    printed = io.StringIO()
    try:
        with contextlib.redirect_stdout(printed):
            result = plain(action())
    except (Exception, SystemExit) as error:
        result = plain(error)
    printed = re.sub(r'"generated_at": "[^"]*"', '', printed.getvalue())
    line = sys._getframe(1).f_lineno
    OUT.append([result, printed, sorted(set(SAID.getvalue().splitlines())) if parallel else SAID.getvalue(), line])
    SAID.seek(0)
    SAID.truncate()


def in_threads(actions: list) -> list:
    """What all `actions` return when they run at the same time."""
    found = [None] * len(actions)
    start = threading.Barrier(len(actions))

    def run(index: int) -> None:
        start.wait()
        try:
            found[index] = plain(actions[index]())
        except Exception as error:
            found[index] = plain(error)

    threads = [threading.Thread(target=run, args=(index,)) for index in range(len(actions))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return found


def scan_in_child(config: dict, name: str) -> list:
    with transient_settings(config):
        return plain(scan_file(name))


def in_processes(method: str, config: dict, names: list) -> list:
    with multiprocessing.get_context(method).Pool(2) as pool:
        return pool.starmap(scan_in_child, [(config, name) for name in names])


def written(name: str, text: str) -> None:
    with open(name, 'wb') as f:
        f.write(text.encode('utf-8', 'surrogateescape'))


# Most of these keep something that never changes. The last three are filled when the filters first run, and the
# library doesn't tell exactly if they would have. It matters only to programs that then change the settings of
# these filters without clearing the caches.
CONSTANT_CACHES = re.compile(
    r'\.(transformers|filters\.heuristic|filters\.allowlist)\b|\._get_(line|secret)_exclusion_regex$|\.get_filters$',
)


def caches() -> dict:
    found = {}
    for name, module in sorted(sys.modules.items()):
        if not name.startswith('detect_secrets.') or name.startswith('detect_secrets.audit'):
            continue
        for key, value in sorted(vars(module).items()):
            if CONSTANT_CACHES.search(f'{name}.{key}'):
                continue
            if hasattr(value, 'cache_info') and value.__module__ == name:
                size = value.cache_info().currsize
                # An empty one is the same as a module that has yet to be imported.
                if size:
                    found[f'{name}.{key}'] = size
    return found


def state() -> list:
    """What is left behind for the next call."""
    # First, as new settings are the same whoever is the first to ask for them.
    now = get_settings()
    full = caches()
    return [
        full, plain(now.plugins), plain(now.filters), [[type(p).__name__, plain(vars(p))] for p in get_plugins()],
        [f.path for f in get_filters()], log.level, os.getcwd(),
    ]


class Quiet(SecretsCollection):
    """Someone's subclass."""

    def scan_file(self, filename: str) -> None:
        super().scan_file(filename)
        self.count = getattr(self, 'count', 0) + 1

    def __getitem__(self, filename: str):
        return super().__getitem__(filename.upper())


# Running them

def run_case(case: dict, samples: str, folder: str) -> list:
    os.mkdir(folder)
    os.chdir(folder)
    os.environ['DS_TRACE'] = trace = folder + '.trace'
    os.environ['HOME'] = folder
    for name, text in case['files'].items():
        # Even if the locale can't write the name.
        name = name.encode('utf-8', 'surrogateescape')
        os.makedirs(os.path.dirname(name) or b'.', exist_ok=True)
        written(name, text)
    for name, target in case['links'].items():
        os.symlink(target.encode('utf-8', 'surrogateescape'), name.encode())
    for logger in (log, logging.getLogger('py.warnings')):
        for handler in logger.handlers or [logging.NullHandler()]:
            if isinstance(handler, logging.StreamHandler):
                handler.setStream(SAID)
    sys.stderr = SAID
    names = {**globals(), 'SAMPLES': samples}
    try:
        exec(compile(case['program'], 'program', 'exec'), names)
    except Exception as error:
        OUT.append(['END', plain(error)])
    show(state)
    calls = []
    if os.path.exists(trace):
        with open(trace, encoding='utf-8') as f:
            calls = re.sub(r'"generated_at\\*": \\*"[^"]*"', '', f.read()).splitlines()
    if any(word in case['program'] for word in ('scan_files', 'in_threads', 'in_processes', 'baseline.create')):
        # A process that isn't needed may load the custom code or not.
        calls = sorted({call for call in calls if not call.startswith('["import"')})
    return [OUT, calls]


def main() -> None:
    # Patterns can match the folder's name, so it must be the same for both packages.
    samples, folder = sys.argv[1:]
    sys.stdin.reconfigure(encoding='utf-8')
    os.makedirs(folder)
    status = getattr(sys.modules.get('bloody_secrets'), 'status', None)
    package = os.path.dirname(detect_secrets.__file__)
    out = os.dup(1)
    # All of it first, as a program may read a file named 0.
    cases = sys.stdin.read().splitlines()
    os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
    for index, line in enumerate(cases):
        case = json.loads(line)
        read, write = os.pipe()
        child = os.fork()
        if not child:
            os.setsid()
            os.close(read)
            # Programs end up here if they print outside of `show`.
            os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
            try:
                place = f'{folder}/{index}'
                text = json.dumps(run_case(case, samples, place))
                for name, value in (('{cwd}', place), ('{CWD}', place.upper()), ('{package}', package)):
                    text = text.replace(value, name)
                text = re.sub(r'(object \S+ at) 0x[0-9a-f]+', r'\1 0x', text)
            except BaseException:
                text = json.dumps(['WORKER', traceback.format_exc()])
            counts = json.dumps(status() if status else None)
            with open(write, 'w') as f:
                f.write(f'{text}\n{counts}\n')
            os._exit(0)
        os.close(write)

        def stop(*_) -> None:
            os.killpg(child, signal.SIGKILL)

        signal.signal(signal.SIGALRM, stop)
        signal.alarm(TIMEOUT)
        with open(read) as f:
            text = f.read()
        signal.alarm(0)
        _, code = os.waitpid(child, 0)
        if code or text.count('\n') != 2:
            text = json.dumps(['DIED', code]) + '\nnull\n'
        os.write(out, text.encode())
        shutil.rmtree(f'{folder}/{index}', ignore_errors=True)
    shutil.rmtree(folder)


if __name__ == '__main__':
    main()
