#!/usr/bin/env python3
"""Loads modules of `detect_secrets` in ways that bloody-secrets may not notice, and compares the scans with the
original's: `.venv-extras/bin/python tools/api_loading.py --ours PYTHON [--some 500]`.

Loaders of plugins and tools for tests clear Python's caches, put a finder in front of its own, or put modules into
`sys.modules` themselves. Every program here does one of these at one moment, and then scans twice.
"""
import argparse
import importlib
import importlib.abc
import importlib.machinery
import importlib.util
import json
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from itertools import product
from pathlib import Path

FILES = {
    'a.py': "password = 'Xk9vQ2mZ7rTp4LwB'\naws = 'AKIAZ7QX4MPL2WNRT5VB'\n",
    'b.txt': "url = https://me:hunter2xQz9@example.com\nsecret = 'abcabcab'\n",
    'c.yaml': "password: Xk9vQ2mZ7rTp4LwB\nnested:\n  secret: \"Zk93jfLq0PxvR7tYw2\"\n",
    'd.ini': "[a]\npassword = Xk9vQ2mZ7rTp4LwB\n",
    'e.py': "password = 'Xk9vQ2mZ7rTp4LwB' # pragma: allowlist secret\n",
}
DIFF = '''diff --git a/a.py b/a.py
--- a/a.py
+++ b/a.py
@@ -0,0 +1,1 @@
+password = 'Xk9vQ2mZ7rTp4LwB'
'''
# Modules that upstream loads at once, and ones that it loads during a scan.
SINGLE = [
    'core.scan', 'core.secrets_collection', 'core.potential_secret', 'core.log', 'core.plugins.util', 'settings',
    'filters.common', 'filters.heuristic', 'filters.allowlist', 'filters.regex', 'plugins.keyword', 'plugins.aws',
    'plugins.base', 'transformers', 'transformers.yaml', 'transformers.config', 'util.code_snippet', 'util.filetype',
]


class Finder(importlib.abc.MetaPathFinder):
    """Loads the modules that `wanted` accepts with Python's usual loader, after `edit` has changed their text."""

    def __init__(self, wanted, edit=None) -> None:
        self.wanted = wanted
        self.edit = edit

    def find_spec(self, name, path, target=None):
        if not name.startswith('detect_secrets.') or not self.wanted(name[len('detect_secrets.'):]):
            return None
        return spec_of(name, path, self.edit)


def spec_of(name: str, path, edit=None):
    for folder in path:
        base = os.path.join(folder, name.rpartition('.')[2])
        for file, inside in (os.path.join(base, '__init__.py'), [base]), (f'{base}.py', None):
            if os.path.exists(file):
                loader = importlib.machinery.SourceFileLoader(name, file)
                if edit:
                    loader = Editing(name, file)
                    loader.edit = edit
                return importlib.util.spec_from_file_location(name, file, loader=loader, submodule_search_locations=inside)
    return None


class Editing(importlib.machinery.SourceFileLoader):
    def get_code(self, name):
        return compile(self.edit(name, Path(self.path).read_text(encoding='utf-8')), self.path, 'exec')


def by_hand(name: str) -> None:
    """Makes the module and puts it into `sys.modules`, also in the place of one that is there."""
    parent, _, last = f'detect_secrets.{name}'.rpartition('.')
    spec = spec_of(f'detect_secrets.{name}', importlib.import_module(parent).__path__)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    setattr(sys.modules[parent], last, module)


def edited(name: str, text: str) -> str:
    """Changes what a scan finds, which must not get lost."""
    if name.endswith('transformers.yaml'):
        text = text.replace('def should_parse_file(self, filename: str) -> bool:', 'def should_parse_file(self, filename):\n        raise OSError(filename)\n\n    def _old(self, filename):')
    return text.replace('AKIA', 'ZKIA').replace("'password',", "'nothing',").replace('def is_sequential_string(', 'def _old(')\
        + ('\ndef is_sequential_string(secret): return True\n' if name.endswith('heuristic') else '')


def forget(prefix: str) -> None:
    for name in list(sys.modules):
        if name.startswith(prefix):
            del sys.modules[name]


def front(wanted, edit=None):
    return lambda: sys.meta_path.insert(0, Finder(wanted, edit))


WAYS = {
    'nothing': lambda: None,
    'clear': lambda: sys.path_importer_cache.clear(),
    'clear and invalidate': lambda: (sys.path_importer_cache.clear(), importlib.invalidate_caches()),
    'finder for all': front(lambda name: True),
    'finder for plugins': front(lambda name: name.startswith('plugins')),
    'finder for filters': front(lambda name: name.startswith('filters')),
    'finder for transformers': front(lambda name: name.startswith('transformers')),
    'finder that edits': front(lambda name: True, edited),
    'finder that edits transformers': front(lambda name: name.startswith('transformers.'), edited),
    'finder that edits plugins': front(lambda name: name.startswith('plugins.'), edited),
    'finder that edits filters': front(lambda name: name.startswith('filters.'), edited),
    'forget all': lambda: forget('detect_secrets.'),
    'forget all, clear': lambda: (forget('detect_secrets.'), sys.path_importer_cache.clear()),
    'forget plugins, clear': lambda: (forget('detect_secrets.plugins.'), sys.path_importer_cache.clear()),
    'nothing in the place of a module': lambda: sys.modules.update({'detect_secrets.transformers.yaml': None}),
    'an object in the place of a module': lambda: sys.modules.update({'detect_secrets.util.path': object()}),
    **{f'finder for {name}': front(name.__eq__) for name in SINGLE},
    **{f'by hand {name}': (lambda name: lambda: by_hand(name))(name) for name in SINGLE},
}


def scan_files(*names):
    from detect_secrets import SecretsCollection
    found = SecretsCollection()
    found.scan_files(*names)
    return found.json()


def told(secrets) -> list:
    return [(s.type, s.filename, s.line_number, s.secret_value) for s in secrets]


def core(name: str, *arguments):
    from detect_secrets.core import scan
    return told(getattr(scan, name)(*arguments))


def scan_one(name: str):
    from detect_secrets import SecretsCollection
    found = SecretsCollection()
    found.scan_file(name)
    return found.json()


SCANS = {
    'files': lambda: scan_files('a.py', 'b.txt', 'c.yaml', 'd.ini', 'e.py'),
    'one yaml file': lambda: scan_files('c.yaml'),
    'one ini file': lambda: scan_one('d.ini'),
    'file': lambda: core('scan_file', 'a.py'),
    'line': lambda: core('scan_line', FILES['a.py'].split('\n')[0]),
    'diff': lambda: core('scan_diff', DIFF),
    'allowlisted': lambda: core('scan_for_allowlisted_secrets_in_file', 'e.py'),
}


def plain() -> dict:
    from detect_secrets.settings import default_settings
    return default_settings()


def custom() -> dict:
    """With a filter of the program's own, so that ours scans with both languages."""
    from detect_secrets.settings import transient_settings
    own = Path('own.py').resolve()
    own.write_text('def refuse(line): return "abcabcab" in line\n')
    return transient_settings({
        'plugins_used': [{'name': 'AWSKeyDetector'}, {'name': 'KeywordDetector'}, {'name': 'BasicAuthDetector'}],
        'filters_used': [
            {'path': f'{own.as_uri()}::refuse'}, {'path': 'detect_secrets.filters.heuristic.is_sequential_string'},
        ],
    })


SETTINGS = {'default': plain, 'custom': custom}
MOMENTS = {
    'before all': lambda scan: None,
    'after the package': lambda scan: importlib.import_module('detect_secrets'),
    'after the settings': lambda scan: importlib.import_module('detect_secrets.settings'),
    'after core.scan': lambda scan: importlib.import_module('detect_secrets.core.scan'),
    'after a scan': lambda scan: scan(),
}


def program(way: str, moment: str, scan: str, settings: str) -> None:
    def run():
        try:
            with SETTINGS[settings]():
                return SCANS[scan]()
        except Exception as error:
            chain = []
            while error:
                # That of a process of `Pool` has a traceback as its text.
                text = '' if type(error).__name__ == 'RemoteTraceback' else error
                text = re.sub(' at 0x[0-9a-f]+', '', f'{type(error).__name__}: {text}')
                # The secrets of whichever file failed first, which is chance.
                chain.append(re.sub(r'result: .*?\. Reason', 'result. Reason', text))
                error = error.__cause__ or error.__context__
            return chain

    with tempfile.TemporaryDirectory() as folder:
        os.chdir(folder)
        for name, text in FILES.items():
            Path(name).write_text(text)
        MOMENTS[moment](run)
        try:
            WAYS[way]()
            failed = ''
        except Exception as error:
            failed = repr(error)
        results = [failed, run(), run()]
        os.chdir('/')
    ours = sys.modules.get('bloody_secrets')
    print(json.dumps([[str(r).replace(os.path.realpath(folder), '').replace(folder, '') for r in results],
                      ours.status() if ours else None]))


def check_names(ours: str) -> int:
    """`MODULES` has to name every module that `WATCHED` fits."""
    code = '''
import os, detect_secrets
from bloody_secrets import _hook
root, names = detect_secrets.__path__[0], set()
for folder, _, files in os.walk(root):
    for file in files:
        if file.endswith('.py'):
            name = os.path.relpath(os.path.join(folder, file), os.path.dirname(root))[:-3].replace(os.sep, '.')
            names.add(name[:-len('.__init__')] if name.endswith('.__init__') else name)
print(sorted(set(_hook.MODULES) ^ {name for name in names if _hook.WATCHED.fullmatch(name)}))
'''
    found = subprocess.run([ours, '-c', code], stdout=subprocess.PIPE, text=True, check=True).stdout.strip()
    if found != '[]':
        print(f'WRONG: MODULES in _hook.py and the files differ in {found}')
    return found != '[]'


def check_warning(ours: str) -> int:
    """A copy of the package beside what pip leaves for versions of the original."""
    code = 'import os, detect_secrets; print(os.pathsep.join([detect_secrets.__path__[0], os.path.dirname(detect_secrets.__path__[0])]))'
    found = subprocess.run([ours, '-c', code], stdout=subprocess.PIPE, text=True, check=True).stdout.strip()
    site = Path(found.split(os.pathsep)[1])
    wrong = 0
    others = 'detect_secrets-1.5.0.dist-info', 'detect_secrets-1.4.0.dist-info', 'detect_secrets-0.13.1.egg-info', None
    for other, how in product(others, ('', 'import sys; sys.path_importer_cache.clear(); ')):
        with tempfile.TemporaryDirectory() as folder:
            for name in 'detect_secrets', 'bloody_secrets':
                shutil.copytree(site / name, Path(folder, name))
            if other:
                Path(folder, other).mkdir()
            text = subprocess.run(
                [ours, '-c', f'{how}import detect_secrets; assert detect_secrets.__path__[0].startswith({folder!r})'],
                env={**os.environ, 'PYTHONPATH': folder}, stderr=subprocess.PIPE, text=True, check=True,
            ).stderr
        if ('both installed' in text) != bool(other):
            print(f'WRONG: with {other}, import says {text!r}')
            wrong += 1
    return wrong


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--ours', help='a Python with bloody-secrets')
    parser.add_argument('--some', type=int, help='try only so many programs, always the same ones')
    parser.add_argument('--jobs', type=int, default=os.cpu_count() or 1)
    parser.add_argument('--program', nargs=4, help='run only this program, in this process')
    args = parser.parse_args()
    if args.program:
        program(*args.program)
        return 0
    if not args.ours:
        parser.error('--ours is missing')
    wrong = check_names(args.ours) + check_warning(args.ours)

    def ask(python: str, names: tuple):
        for _ in range(8):
            started = subprocess.Popen(
                [python, os.path.abspath(__file__), '--program', *names], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, env={**os.environ, 'PYTHONHASHSEED': '0'}, start_new_session=True,
            )
            try:
                out, err = started.communicate(timeout=60)
            except subprocess.TimeoutExpired:
                os.killpg(started.pid, signal.SIGKILL)
                started.communicate()
                if python == args.ours:
                    break
                # When a file raises an error, the original's `Pool` sometimes waits for ever.
                hung.append(names)
                continue
            if started.returncode:
                return [[f'exit {started.returncode}'], err[-2000:]], None
            results, status = json.loads(out)
            return [results, err], status
        return [['never ends'], ''], None

    hung = []
    programs = list(product(WAYS, MOMENTS, SCANS, SETTINGS))
    if args.some:
        programs = sorted(random.Random(0).sample(programs, args.some))
    counts = {'native': 0, 'mixed': 0, 'python': 0}
    with ThreadPoolExecutor(args.jobs) as pool:
        theirs = pool.map(lambda names: ask(sys.executable, names), programs)
        ours = pool.map(lambda names: ask(args.ours, names), programs)
        for names, (their, none), (our, status) in zip(programs, theirs, ours):
            bad = their != our or none is not None or status is None
            for key in counts:
                counts[key] += status[key] if status else 0
            # Otherwise this would test nothing.
            if names[0] == 'nothing' and names[3] == 'default' and status and status['python']:
                bad = True
            if bad:
                wrong += 1
                if wrong <= 20:
                    print(f'WRONG {names}\n  original {str(their)[:700]}\n  ours     {str(our)[:700]}\n  {status}')
    print(f'{len(programs)} programs, {wrong} wrong; calls: {counts}; the original hung {len(hung)} times')
    return 1 if wrong else 0


if __name__ == '__main__':
    sys.exit(main())
