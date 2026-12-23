"""Turns the inputs of upstream's own tests into cases for `fuzz.py`.

`record` runs upstream's test suite once with this file as a pytest plugin. It notes every call a test makes
to the functions in `watched`: arguments, settings, files and typed answers. `cases` makes command lines
of them. A test without any such call can't be expressed as a run; `REASONS` says why, and
`tools/fuzz.py --upstream` fails if a test is neither.
"""
import inspect
import itertools
import json
import os
import re
import subprocess
import sys
from pathlib import Path

OUT = os.environ.get('UPSTREAM_INPUTS')

# Tests no command line can express, as regular expressions for their names.
REASONS = (
    (r'^plugins/.*(test_get_secret_access_key|test_find_)', 'a helper that only verification uses'),
    (r'^plugins/.*verify', 'verifies a secret over a fake network'),
    (r'^plugins/base_test', 'checks that the plugin classes have different names'),
    (r'^core/plugins/initialize_test', 'loads or looks up plugin classes by themselves'),
    (r'^audit/iterator_test', 'a Python iterator by itself; labelling uses it'),
    (r'^audit/io_test', 'builds the prompt by itself; labelling prints it'),
    (r'^core/secrets_collection_test.*TestScanDiff', 'scans a diff, which neither program offers'),
    (r'^core/(potential_secret|secrets_collection)_test', 'a method of a Python object, without a file; the hook uses trim and equality'),
    (r'^util/', 'a helper by itself'),
    (r'^transformers/import_test', 'lists the transformer classes'),
    (r'^core/upgrades', 'a custom plugin in an old baseline'),
)


# Recording: this half runs inside pytest

current, calls, results = '', [], {}


def file_text(path: str):
    """What the port needs of a file or folder the test names."""
    if os.path.isdir(path) and os.path.isabs(path) and not path.startswith(os.getcwd()):
        found = {}
        for folder, folders, names in os.walk(path):
            if '.git' in folders:
                folders.remove('.git')
            for name in names:
                full = os.path.join(folder, name)
                found[os.path.relpath(full, path)] = Path(full).read_bytes().decode('utf-8', 'surrogateescape')
        return {'folder': found}
    if os.path.isfile(path) and os.path.getsize(path) < 400_000:
        return Path(path).read_bytes().decode('utf-8', 'surrogateescape')
    return None


def plain(value):
    """`value` as JSON, or its text for objects that have some."""
    if hasattr(value, 'getvalue'):
        return {'content': value.getvalue()}
    if hasattr(value, 'previous_line') and hasattr(value, 'lines'):
        return {'lines': list(value.lines)}
    if isinstance(value, os.PathLike):
        return str(value)
    if isinstance(value, dict):
        return {str(k): plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [plain(v) for v in value]
    try:
        return json.loads(json.dumps(value))
    except (TypeError, ValueError):
        return None


def watched() -> dict:
    """Code objects to watch, with the name to file their calls under."""
    import pkgutil
    from importlib import import_module

    import detect_secrets.filters
    import detect_secrets.plugins
    from detect_secrets import main
    from detect_secrets import pre_commit_hook
    from detect_secrets.audit.report import generate_report
    from detect_secrets.core import baseline
    from detect_secrets.core import scan
    from detect_secrets.core.secrets_collection import SecretsCollection
    from detect_secrets.core.usage import ParserBuilder
    from detect_secrets.plugins import high_entropy_strings as entropy
    from detect_secrets.transformers import config
    from detect_secrets.transformers import yaml

    found = {
        main.main: 'main', main.scan_adhoc_string: 'line', pre_commit_hook.main: 'hook', ParserBuilder.parse_args: 'parse',
        scan.scan_line: 'line', scan.scan_file: 'scan_file', scan.get_files_to_scan: 'list', scan.scan_diff: 'diff',
        SecretsCollection.scan_file: 'scan_file', SecretsCollection.scan_files: 'scan_files', SecretsCollection.scan_diff: 'diff',
        baseline.create: 'list', baseline.load: 'baseline', baseline.upgrade: 'baseline',
        config.IniFileParser.__init__: 'text', yaml.YAMLFileParser.__init__: 'text',
        config.ConfigFileTransformer.parse_file: 'text', config.EagerConfigFileTransformer.parse_file: 'text',
        yaml.YAMLTransformer.parse_file: 'text', generate_report: 'report',
        entropy.HighEntropyStringsPlugin.calculate_shannon_entropy: 'entropy', entropy.HexHighEntropyString.calculate_shannon_entropy: 'entropy',
        entropy.Base64HighEntropyString.__init__: 'limit', entropy.HexHighEntropyString.__init__: 'limit',
    }
    for package, kind in ((detect_secrets.plugins, 'plugin'), (detect_secrets.filters, 'filter')):
        for module in pkgutil.iter_modules(package.__path__):
            loaded = import_module(f'{package.__name__}.{module.name}')
            for name, item in vars(loaded).items():
                if kind == 'filter' and inspect.isfunction(item) and item.__module__ == loaded.__name__ and not name.startswith('_'):
                    found[item] = 'filter'
                elif kind == 'plugin' and inspect.isclass(item):
                    for method in ('analyze_line', 'analyze_string'):
                        if inspect.isfunction(vars(item).get(method)):
                            found[vars(item)[method]] = 'plugin'
    return {getattr(f, '__wrapped__', f).__code__: (kind, f.__name__) for f, kind in found.items()}


def answers() -> list:
    """The answers a test will give to `input`, without using them up."""
    from detect_secrets.audit import io
    fake = getattr(io, 'input', None)
    if fake is None or fake.side_effect is None:
        return []
    kept = list(itertools.islice(fake.side_effect, 200))
    fake.side_effect = kept
    return [str(k) for k in kept]


def started(code, _offset) -> None:
    frame = sys._getframe(1)
    caller = frame.f_back
    while caller and ('/util/inject.py' in caller.f_code.co_filename or '/unittest/' in caller.f_code.co_filename or '/contextlib.py' in caller.f_code.co_filename):
        caller = caller.f_back
    if not current or not caller or not re.search(r'/(tests|testing)/', caller.f_code.co_filename):
        return
    from detect_secrets.settings import get_settings
    kind, name = kinds[code]
    given = {k: plain(v) for k, v in frame.f_locals.items() if k not in ('self', 'cls')}
    owner = type(frame.f_locals['self']).__name__ if 'self' in frame.f_locals else ''
    settings = get_settings()
    texts = {}
    for text in strings([given, plain(settings.filters)]):
        if text and len(text) < 300 and '\0' not in text and (found := file_text(text)) is not None:
            texts[text] = found
    calls.append({
        'kind': kind, 'name': name, 'owner': owner, 'given': given, 'files': texts,
        'plugins': plain([{'name': k, **v} for k, v in settings.plugins.items()]),
        'filters': plain([{'path': k, **v} for k, v in settings.filters.items()]),
        'answers': answers() if kind == 'main' else [],
    })


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from strings(v)


kinds = {}


def pytest_runtest_call(item) -> None:
    global current
    if not kinds:
        kinds.update(watched())
        sys.monitoring.use_tool_id(3, 'inputs')
        sys.monitoring.register_callback(3, sys.monitoring.events.PY_START, started)
        for code in kinds:
            sys.monitoring.set_local_events(3, code, sys.monitoring.events.PY_START)
    current = item.nodeid
    calls.clear()


def pytest_runtest_teardown(item) -> None:
    global current
    if current:
        results[current.removeprefix('tests/')] = list(calls)
    current = ''


def pytest_sessionfinish() -> None:
    if OUT:
        Path(OUT).write_text(json.dumps(results))


# Making cases: this half runs inside fuzz.py

def record(ref: Path, python: Path, out: Path, env: dict) -> dict:
    if not out.exists():
        subprocess.run(
            [str(python), '-m', 'pytest', '-q', '-p', 'no:cacheprovider', '-p', 'upstream_inputs', 'tests'], cwd=ref, check=True,
            env={**env, 'PYTHONDONTWRITEBYTECODE': '1', 'UPSTREAM_INPUTS': str(out), 'PYTHONPATH': str(Path(__file__).parent)},
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    return json.loads(out.read_text())


def cases(tests: dict, ref: Path) -> tuple:
    """`{test: [case steps]}` and `{test: why there are none}`."""
    made, missing = {}, {}
    for test, recorded in tests.items():
        steps = [s for s in (Expresser(ref).steps(call) for call in recorded) if s]
        if steps:
            made[test] = steps
        else:
            missing[test] = next((why for pattern, why in REASONS if re.search(pattern, test)), '')
    return made, missing


class Expresser:
    """Makes the steps for one recorded call."""

    def __init__(self, ref: Path) -> None:
        self.ref = ref

    def steps(self, call: dict) -> list:
        self.call, self.out, self.names = call, [['git', 'init', '-q', '.']], {}
        given = call['given']
        runs = getattr(self, call['kind'])(given)
        if not runs:
            return []
        if call['kind'] not in ('main', 'hook', 'parse', 'baseline') and self.settings():
            runs += [['run', 'detect-secrets', ['-v', *a[2]] if a[2][0] == 'scan' else a[2], a[3], None]
                     for a in [[*r[:2], [*r[2], '--baseline', 'settings.json'], *r[3:]] for r in runs if '--string' not in r[2] and r[1] == 'detect-secrets'][:1]]
        return [*self.out, ['git', 'add', '-A'], *runs]

    def settings(self) -> bool:
        """Writes a baseline with the test's settings, unless they are the defaults."""
        plugins, filters = self.call['plugins'], self.call['filters']
        if plugins is None or filters is None or not plugins or any('path' in p for p in plugins):
            return False
        filters = [{k: self.path(v) if k in ('file_name', 'model') and v else v for k, v in f.items()} for f in filters
                   if f['path'].startswith('detect_secrets.') and 'verification' not in f['path']]
        self.write('settings.json', json.dumps({'version': '1.5.0', 'plugins_used': plugins, 'filters_used': filters, 'results': {}}, indent=1))
        return True

    def write(self, name: str, text: str) -> None:
        self.out.append(['write', name, text])

    def path(self, text: str) -> str:
        """`text`, with the files it names put into the tree. Outside the repository they get a new name."""
        text = text.replace(str(self.ref) + '/', '')
        found = self.call['files'].get(text)
        if text in self.names:
            return self.names[text]
        name = text
        if os.path.isabs(text):
            name = f'outside{len(self.names)}' + os.path.splitext(text)[1]
        self.names[text] = name
        if isinstance(found, dict):
            self.out.append(['mkdir', name])
            self.out.append(['git', 'init', '-q', name])
            for file, content in found['folder'].items():
                self.write(f'{name}/{file}', content)
            self.out.append(['git', '-C', name, 'add', '-A'])
        elif found is not None:
            self.write(name, found)
        elif (self.ref / text).is_dir() and text and not os.path.isabs(text):
            self.out.append(['copy', text])
        return name

    @staticmethod
    def scan(*args: str) -> list:
        return ['run', 'detect-secrets', [*(a for a in args if a.startswith('-v') or a in ('-c', '1')), 'scan', '-n', *(a for a in args if not a.startswith('-v') and a not in ('-c', '1'))], '', None]

    def content(self, text: str, names: tuple) -> list:
        runs = []
        for name in names:
            self.write(name, text)
            runs += [self.scan('-vv', name), ['run', 'detect-secrets-hook', ['-n', '--json', name], '', None],
                     self.scan('-vv', name, '--base64-limit=1', '--hex-limit=1')]
        return runs

    @staticmethod
    def string(text: str) -> list:
        return [['run', 'detect-secrets', ['scan', '-n', f'--string={text}'], '', None]] if text and '\0' not in text else []

    # One method for each kind of call

    def names_for(self, filename) -> tuple:
        extension = os.path.splitext(filename or '')[1]
        return ('a' + extension,) if extension else ('a.txt', 'a.py')

    def plugin(self, given: dict) -> list:
        text = given.get('line') or given.get('string') or ''
        return self.content(text + '\n', self.names_for(given.get('filename'))) + self.string(text) if text else []

    def line(self, given: dict) -> list:
        return self.content(given['line'] + '\n', ('a.txt', 'a.py')) + self.string(given['line'])

    def text(self, given: dict) -> list:
        file = given.get('file')
        text = file.get('content') if isinstance(file, dict) else None
        return self.content(text, ('a.yaml', 'a.txt', 'a.ini')) if text is not None else []

    def filter(self, given: dict) -> list:
        secret, line, context = given.get('secret'), given.get('line'), given.get('context')
        if 'filename' in given and secret is None and line is None:
            name = given['filename'].lstrip('/')
            if not name or '..' in name:
                return []
            self.write(name, 'password = "hunter2hunter2"\n')
            return [self.scan('-v', name), self.scan('-v', '-c', '1', '--all-files', name, '.')]
        if context:
            return self.content('\n'.join([*context['lines'], line or '']) + '\n', self.names_for(given.get('filename')))
        if secret is None and line is None:
            return []
        lines = [line] if line is not None else [f'password = "{secret}"', f"x: '{secret}'", f'{secret}']
        return self.content('\n'.join(lines) + '\n', ('a.txt', 'a.py', 'a.yaml')) + self.string(secret or line)

    def files(self, names: list) -> list:
        return [self.path(n) for n in names]

    def scan_file(self, given: dict) -> list:
        name = self.path(given['filename'])
        return [self.scan('-vv', name), ['run', 'detect-secrets-hook', ['-n', '-v', name], '', None]]

    def scan_files(self, given: dict) -> list:
        return [self.scan('-v', '-c', '1', *self.files(given['filenames']))]

    def list(self, given: dict) -> list:
        root = [self.path(given['root'])] if given.get('root') else []
        words = ['--all-files'] if given.get('should_scan_all_files') else []
        paths = self.files(given['paths'])
        return [['run', 'detect-secrets', [*(['-C', *root] if root else []), '-v', '-c', '1', 'scan', '-n', *words, *paths], '', None]]

    def entropy(self, given: dict) -> list:
        return self.string(given['data'])

    def limit(self, given: dict) -> list:
        # The defaults say nothing.
        if given['limit'] in (3.0, 4.5):
            return []
        option = '--hex-limit' if self.call['owner'].startswith('Hex') else '--base64-limit'
        return [self.scan(f"{option}={given['limit']}", 'a.py')]

    def report(self, given: dict) -> list:
        name = self.path(given['baseline_file'])
        return [['run', 'detect-secrets', ['audit', '--report', *words, name], '', None] for words in ([], ['--only-real'], ['--only-false'])]

    def diff(self, given: dict) -> list:
        return []

    def baseline(self, given: dict) -> list:
        base = given.get('baseline')
        if not isinstance(base, dict):
            return []
        self.write('b.json', json.dumps(base, indent=1))
        for name in base.get('results') or {}:
            if (self.ref / name).is_file():
                self.write(name, (self.ref / name).read_text())
        return [self.scan('--baseline', 'b.json', '--slim', 'a.py'), ['run', 'detect-secrets', ['audit', '--report', 'b.json'], '', None],
                ['run', 'detect-secrets', ['audit', 'b.json'], 'y\nn\ns\n', None]]

    def argv(self, args: list, program: str) -> list:
        words = []
        for word in args:
            name, sep, value = word.partition('=')
            known = lambda w: w in self.call['files'] or (self.ref / w).exists() and w  # noqa: E731
            words.append(f'{name}={self.path(value)}' if sep and known(value) else self.path(word) if known(word) else word)
        # The policy needs the network, and only decides what happens to findings that can be verified.
        words = [w for w in words if w != '--only-verified']
        if not {'-n', '--no-verify'} & set(words) and 'audit' not in words:
            words.insert(words.index('scan') + 1 if 'scan' in words else 0, '-n')
        words = ['-n' if w == '--no-verify' else w for w in words]
        typed = ''.join(a + '\n' for a in self.call['answers']) if 'audit' in words else 'AKIAIOSFODNN7EXAMPLE\n' if '--string' in words else ''
        return [['run', program, words, typed, None]]

    def main(self, given: dict) -> list:
        return self.argv(given['argv'], 'detect-secrets') if given.get('argv') else []

    def hook(self, given: dict) -> list:
        return self.argv(given['argv'], 'detect-secrets-hook') if given.get('argv') else []

    def parse(self, given: dict) -> list:
        args = given.get('argv')
        if args is None:
            return []
        self.write('a.py', "password = 'hunter2hunter2'\nx = 'c3VwZXIgbG9uZyBzdHJpbmcgc2hvdWxkIGNhdXNlIGVub3VnaCBlbnRyb3B5'\n")
        main = {'scan', 'audit'} & set(args)
        return self.argv(args, 'detect-secrets') if main else self.argv([*args, 'a.py'], 'detect-secrets-hook')
