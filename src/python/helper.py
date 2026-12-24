"""Runs custom plugins and filters for the port. `tools/gen_python.py` embeds this file.

Upstream's own code does the work, from the copy the program carries: it parses the options, keeps the
settings, walks through files, lines, plugins and filters, and calls the user's code. Three things are
replaced, because the port does them faster: reading and transforming files, searching with the built-in
plugins, and the built-in filters on lines and on what those plugins found. Whenever the order of calls
could show, or the port has trouble with a file, upstream's code does those too.

Messages in both directions are two little-endian `u32` lengths, a JSON header and a block of bytes.
The program sends an operation and answers questions (`ask`) until it gets a reply without one.
"""
import importlib
import importlib.abc
import importlib.machinery
import importlib.util
import json
import os
import re
import struct
import sys
import types

ROOT = '<detect-secrets>/detect_secrets'
# How `multiprocessing` starts processes by default: afresh, or as copies of the main process.
AFRESH = sys.platform == 'darwin'


class NotPorted(BaseException):
    """The port can't do what the original does here."""


class Crash(BaseException):
    """The port found that the original raises an exception here. The message names it."""


class Gone(BaseException):
    """The program has closed its end."""


class Channel:
    def __init__(self, reading: int, writing: int) -> None:
        self.reading = reading
        self.writing = writing

    def _read(self, size: int) -> bytes:
        parts = []
        while size:
            part = os.read(self.reading, min(size, 1 << 20))
            if not part:
                raise Gone
            parts.append(part)
            size -= len(part)
        return b''.join(parts)

    def receive(self):
        head, body = struct.unpack('<II', self._read(8))
        return json.loads(self._read(head)), self._read(body)

    def send(self, message) -> None:
        data = json.dumps(message).encode()
        data = memoryview(struct.pack('<II', len(data), 0) + data)
        while data:
            data = data[os.write(self.writing, data):]

    def ask(self, **question):
        self.send(question)
        return self.receive()


class Lazy(types.ModuleType):
    """Imports the real module on first use. Upstream only needs `requests` to verify secrets.

    Until something has imported it, none of its exceptions can be raised. So `except` clauses and
    annotations don't need it either.
    """

    def __getattr__(self, name):
        if self.__name__ not in sys.modules:
            if name in UNUSED:
                return UNUSED[name]
            if name.startswith('__'):
                # `inspect` asks every module for its `__file__`.
                raise AttributeError(name)
        return getattr(importlib.import_module(self.__name__), name)


UNUSED = {
    'exceptions': types.SimpleNamespace(RequestException=type('RequestException', (OSError,), {})),
    'Response': type('Response', (), {}),
}


class Package(importlib.abc.MetaPathFinder, importlib.abc.InspectLoader):
    """Imports `detect_secrets` from memory, whatever else is installed."""

    def __init__(self, sources) -> None:
        self.sources = sources

    def _path(self, name: str):
        path = name.replace('.', '/')
        for candidate in (path + '/__init__.py', path + '.py'):
            if candidate in self.sources:
                return candidate
        return None

    def find_spec(self, name, path=None, target=None):
        if name.partition('.')[0] != 'detect_secrets':
            return None
        found = self._path(name)
        if not found:
            return None
        spec = importlib.machinery.ModuleSpec(
            name, self, origin='<detect-secrets>/' + found, is_package=self.is_package(name),
        )
        spec.has_location = True
        if spec.submodule_search_locations is not None:
            spec.submodule_search_locations.append('<detect-secrets>/' + name.replace('.', '/'))
        return spec

    def is_package(self, name: str) -> bool:
        return self._path(name).endswith('/__init__.py')

    def get_source(self, name: str) -> str:
        return self.sources[self._path(name)]

    def create_module(self, spec):
        return None

    def exec_module(self, module) -> None:
        source = self.get_source(module.__name__)
        source = re.sub(r'^import requests$', "requests = __import__('sys').modules['<requests>']", source, flags=re.M)
        exec(compile(source, module.__spec__.origin, 'exec', dont_inherit=True), module.__dict__)


class Folder:
    """Lists a folder of the package for `pkgutil`."""
    sources = {}

    def __init__(self, path: str) -> None:
        if path != ROOT and not path.startswith(ROOT + '/'):
            raise ImportError
        self.prefix = path[len('<detect-secrets>/'):] + '/'

    def find_spec(self, name, target=None):
        return None

    def iter_modules(self, prefix: str = ''):
        names = {}
        for path in self.sources:
            if path.startswith(self.prefix):
                name, slash, rest = path[len(self.prefix):].partition('/')
                if slash and rest == '__init__.py':
                    names[name] = True
                elif not slash and name != '__init__.py':
                    names[name[:-len('.py')]] = False
        for name in sorted(names):
            yield prefix + name, names[name]


def install(sources) -> None:
    Folder.sources = sources
    sys.modules['<requests>'] = Lazy('requests')
    sys.meta_path.insert(0, Package(sources))
    sys.path_hooks.insert(0, Folder)


# Filters the port applies itself, once they are in the settings. The rest of the built-in ones look only
# at file names, which upstream's code handles.
OWN_FILTERS = [
    ('allowlist', 'is_line_allowlisted'),
    ('heuristic', 'is_sequential_string'),
    ('heuristic', 'is_potential_uuid'),
    ('heuristic', 'is_likely_id_string'),
    ('heuristic', 'is_templated_secret'),
    ('heuristic', 'is_prefixed_with_dollar_sign'),
    ('heuristic', 'is_indirect_reference'),
    ('heuristic', 'is_not_alphanumeric_string'),
    ('regex', 'should_exclude_line'),
    ('regex', 'should_exclude_secret'),
    ('wordlist', 'should_exclude_secret'),
    ('gibberish', 'should_exclude_secret'),
]
POLICY = 'detect_secrets.filters.common.is_ignored_due_to_verification_policies'


class Bridge:
    """Upstream's scan with the port's answers in it."""

    def __init__(self, channel: Channel) -> None:
        self.channel = channel
        # What the port said about the lines being scanned; `.None` where upstream's code must do it all.
        self.answer = None
        self.allowlisted = False
        self.reached = False
        self.logs = False
        self.children = []
        # The way to `nurse`, and its process.
        self.starter = None
        self.nurse_process = 0

    def load(self) -> None:
        import detect_secrets.filters.common
        from detect_secrets import filters
        from detect_secrets import settings
        from detect_secrets.constants import VerifiedResult
        from detect_secrets.core import scan
        from detect_secrets.plugins.base import BasePlugin

        self.filters, self.settings, self.scan, self.base = filters, settings, scan, BasePlugin
        self.result = VerifiedResult
        self.original_lines = scan._process_line_based_plugins
        self.original_gibberish = filters.gibberish.should_exclude_secret
        scan._process_line_based_plugins = self.process_lines
        scan._scan_for_allowlisted_secrets_in_lines = self.process_allowlisted
        scan._get_lines_from_file = self.lines_of

        def word_list(secret):
            return self.ask_filter('wordlist', secret.lower())

        def gibberish(secret, plugin=None):
            if isinstance(plugin, filters.gibberish.PrivateKeyDetector):
                return False
            if not (set(secret) - set('0123456789abcdefABCDEF-')):
                return False
            return self.ask_filter('gibberish', secret)

        for module, function in ((filters.wordlist, word_list), (filters.gibberish, gibberish)):
            function.__name__ = 'should_exclude_secret'
            module.should_exclude_secret = function
            # The port has read their files.
            module.initialize = lambda **_: None

    # Settings

    def apply(self, config) -> None:
        """Makes the settings those of the port, without touching what upstream has cached if they are."""
        settings = self.settings.get_settings()
        plugins = {name: options for name, options in config['plugins']}
        filters = {path: options for path, options in config['filters']}
        if list(settings.plugins.items()) != list(plugins.items()):
            settings.plugins = plugins
        if list(settings.filters.items()) != list(filters.items()):
            settings.filters = filters

    def is_native(self, plugin) -> bool:
        """Whether the port runs this plugin itself."""
        config = self.settings.get_settings().plugins.get(type(plugin).__name__)
        return (
            type(plugin).__module__.startswith('detect_secrets.plugins.')
            and config is not None and 'path' not in config
        )

    def verifies(self, plugin) -> bool:
        return self.is_native(plugin) and type(plugin).verify is not self.base.verify

    def verifying(self) -> list:
        """The port's plugins that ask about a secret before the filters see it."""
        if POLICY not in self.settings.get_settings().filters:
            return []
        return [type(p).__name__ for p in self.settings.get_plugins() if self.verifies(p)]

    def connect_plugins(self) -> None:
        for plugin in self.settings.get_plugins():
            self.connect(plugin)

    def connect(self, plugin):
        """Lets the port do what `verify` of a built-in plugin does, also for custom plugins that inherit it.
        Upstream's code still decides when to ask."""
        kind = next(c for c in type(plugin).__mro__ if 'verify' in vars(c))
        if (
            POLICY in self.settings.get_settings().filters and 'verify' not in vars(plugin)
            and kind is not self.base and kind.__module__.startswith('detect_secrets.plugins.')
            # The only one that looks at its plugin.
            and (kind.__name__ != 'AWSKeyDetector' or plugin.denylist[0] == kind.denylist[0])
        ):
            plugin.verify = self.verify_of(kind)
        return plugin

    def verify_of(self, kind):
        def ask(secret, **context):
            reply, _ = self.channel.ask(ask='verify', plugin=kind.__name__, secret=secret, **context)
            if 'stop' in reply:
                raise {'crash': Crash, 'unsupported': NotPorted, 'type': TypeError, 'os': OSError}[reply['stop']](reply['message'])
            return self.result(reply['verdict'])

        def with_context(secret, context):
            return ask(secret, lines=list(context))

        def without_context(secret):
            return ask(secret)

        code = kind.verify.__code__
        verify = with_context if 'context' in code.co_varnames[:code.co_argcount] else without_context
        # Upstream finds these out for methods only.
        verify.path = f'{kind}.verify'
        verify.injectable_variables = {'secret', 'context'} if verify is with_context else {'secret'}
        return verify

    def ask_filter(self, name: str, secret: str) -> bool:
        reply, _ = self.channel.ask(ask='filter', path=f'detect_secrets.filters.{name}.should_exclude_secret', secret=secret)
        if 'stop' in reply:
            raise {'crash': Crash, 'unsupported': NotPorted}[reply['stop']](reply['message'])
        return reply['skip']

    # Files and lines

    def own_filters(self):
        configured = self.settings.get_settings().filters
        return {
            getattr(getattr(self.filters, module), name)
            for module, name in OWN_FILTERS
            if f'detect_secrets.filters.{module}.{name}' in configured
        }

    def lines_of(self, filename: str):
        filters = self.settings.get_filters()
        own = self.own_filters()
        # The port may answer ahead of time as long as none of its filters comes after a custom one.
        order = [f in own for f in filters if f in own or self.is_custom(f)]
        self.prefilter = order == sorted(order, reverse=True)
        self.own = own
        custom_lines = any(f not in own for f in self.scan.get_filters_with_parameter('line'))
        custom_plugins = any(not self.is_native(p) for p in self.settings.get_plugins())
        reply, body = self.channel.ask(
            ask='lines', file=filename, prefilter=self.prefilter, allowlisted=self.allowlisted,
            skips=custom_lines or custom_plugins, verifies=self.verifying(),
        )
        if reply['kind'] == 'missing':
            raise IOError
        # As if upstream's `scan.py` said it.
        self.scan.log.info(f'Checking file: {filename}', stacklevel=2)
        if reply['kind'] == 'binary':
            return
        yield self.take(reply, body)
        reply, body = self.channel.ask(ask='eager')
        if reply['kind'] == 'none':
            return
        yield self.take(reply, body)

    def is_custom(self, function) -> bool:
        """Whether the port knows nothing of a filter that sees lines or secrets."""
        return (
            function is not self.filters.common.is_ignored_due_to_verification_policies
            and not function.injectable_variables.isdisjoint({'line', 'secret', 'context'})
        )

    def take(self, reply, body: bytes):
        if reply['kind'] == 'stop':
            raise {'crash': Crash, 'unsupported': NotPorted}[reply['stop']](reply['message'])
        self.answer = None
        if not reply['trouble'] and not self.logs:
            hits = {}
            for line, name, secret in reply['hits']:
                hits.setdefault(line, {}).setdefault(name, {})[secret] = None
            self.answer = hits, set(reply['skip'])
        if 'ends' not in reply:
            lines = body.decode().split('\n')
            last = lines.pop()
            lines = [line + '\n' for line in lines]
            return lines + [last] if last else lines
        out = []
        start = 0
        for end in reply['ends']:
            out.append(body[start:end].decode('utf-8', 'surrogatepass'))
            start = end
        return out

    # Upstream's functions of the same names, asking the port's answers first.

    def process_lines(self, lines, filename: str):
        self.connect_plugins()
        if self.answer is None:
            yield from self.original_lines(lines=lines, filename=filename)
            return
        yield from self.search(
            [line for _, line in lines], [(number, line.rstrip()) for number, line in lines], filename, True,
        )

    def process_allowlisted(self, lines, filename: str):
        self.settings.get_settings().disable_filters('detect_secrets.filters.allowlist.is_line_allowlisted')
        self.settings.get_filters.cache_clear()
        self.reached = True
        self.connect_plugins()
        numbers, lines = zip(*lines)
        content = [line.rstrip() for line in lines]
        if self.answer is not None:
            yield from self.search(content, list(zip(numbers, content)), filename, False)
            return
        scan = self.scan
        for number, line in zip(numbers, content):
            context = scan.get_code_snippet(content, number)
            if not scan.is_line_allowlisted(filename=filename, line=line, context=context):
                continue
            if scan._is_filtered_out(required_filter_parameters=['line'], filename=filename, line=line):
                continue
            for plugin in self.settings.get_plugins():
                for secret in scan._scan_line(
                    plugin=plugin, filename=filename, line=line, line_number=number, context=context,
                ):
                    yield secret

    def search(self, content, lines, filename: str, whole: bool):
        """`whole` is a normal scan, whose filters see the context. `--only-allowlisted` doesn't show them."""
        scan = self.scan
        hits, skip = self.answer
        prefilter = self.prefilter
        verifying = self.verifying()
        plugins = [(p, self.is_native(p)) for p in self.settings.get_plugins()]
        plugins = [(position, *entry) for position, entry in enumerate(plugins)]
        custom = [entry for entry in plugins if not entry[2]]

        def select(name):
            found = scan.get_filters_with_parameter(name)
            return [f for f in found if f not in self.own] if prefilter else found

        if not whole and not any(
            scan.is_line_allowlisted(filename=filename, line=line, context=scan.get_code_snippet(content, number))
            for number, line in lines
        ):
            # Then the original doesn't load the filters again.
            return
        line_filters, secret_filters, context_filters = select('line'), select('secret'), select('context')
        self.begin(lines, content, filename, not whole)
        for index, (number, line) in enumerate(lines):
            found = hits.get(number)
            if number in skip or not (found or custom or line_filters):
                continue
            context = scan.get_code_snippet(content, number)
            if not whole and not prefilter and not scan.is_line_allowlisted(
                filename=filename, line=line, context=context,
            ):
                continue
            if line_filters:
                known = {'filename': filename, 'line': line}
                if whole:
                    known['context'] = context
                skipped = self.is_filtered_out(line_filters, known)
                if self.has_changed(index):
                    yield from self.go_on(index, None if skipped else -1)
                    return
                if skipped:
                    continue
            for position, plugin, native in plugins if found else custom:
                name = type(plugin).__name__
                if native and name not in found:
                    continue
                if not native or name in verifying:
                    secrets = scan._scan_line(
                        plugin=plugin, filename=filename, line=line, line_number=number, context=context,
                    )
                    for secret in secrets:
                        if whole and scan._is_filtered_out(
                            required_filter_parameters=['context'], filename=secret.filename,
                            secret=secret.secret_value, plugin=plugin, line=line, context=context,
                        ):
                            continue
                        yield secret
                        if self.has_changed(index):
                            yield from self.go_on(index, position, plugin, secrets)
                            return
                    if self.has_changed(index):
                        yield from self.go_on(index, position)
                        return
                    continue
                if len(found[name]) == 1:
                    value, = found[name]
                    secrets = iter([scan.PotentialSecret(
                        type=plugin.secret_type, filename=filename, secret=value, line_number=number,
                    )])
                else:
                    # Upstream puts them into sets, one after the other, whose order also depends on those it drops.
                    secrets = iter([
                        secret for secret in scan.call_function_with_arguments(
                            plugin.analyze_line, filename=filename, line=line, line_number=number, context=context,
                        ) if secret.secret_value in found[name]
                    ])
                for secret in secrets:
                    known = {
                        'filename': filename, 'secret': secret.secret_value, 'plugin': plugin, 'line': line,
                    }
                    if self.is_filtered_out(secret_filters, known):
                        continue
                    if whole and self.is_filtered_out(context_filters, {**known, 'context': context}):
                        continue
                    yield secret
                    if self.has_changed(index):
                        yield from self.go_on(index, position, plugin, secrets, raw=True)
                        return

    # For the Python package, where the caller or custom code may change the settings during a scan. Upstream's code
    # then does the rest of the lines. The commands have no caller.

    def begin(self, lines, content, filename: str, allowlisted: bool) -> None:
        pass

    def has_changed(self, index: int) -> bool:
        return False

    def go_on(self, index: int, position, plugin=None, secrets=(), raw: bool = False):
        raise NotImplementedError

    def is_filtered_out(self, filters, known) -> bool:
        for function in filters:
            try:
                if self.scan.call_function_with_arguments(function, **known):
                    return True
            except TypeError:
                pass
        return False

    # Operations

    def add_plugins(self, message):
        import argparse
        from detect_secrets.core.usage import plugins
        self.apply(message['settings'])
        plugins.parse_args(argparse.Namespace(
            disable_plugin=None, base64_limit=None, hex_limit=None, plugin=[[file] for file in message['files']],
        ))
        return {'plugins': list(self.settings.get_settings().plugins.items())}

    def check_filter(self, message):
        from detect_secrets.core.usage import filters
        self.apply(message['settings'])
        filters._raise_if_custom_filter_path_is_invalid(message['path'])
        return {}

    def forget(self, message):
        """What `--force-use-all-plugins` does to a baseline's settings, which loads its filters first."""
        self.apply(message['settings'])
        self.settings.cache_bust()
        return {}

    def set_verbose(self, message):
        """With log output, upstream's code does everything, so it logs everything."""
        self.logs = message['level'] > 0
        self.scan.log.set_debug_level(message['level'])
        return {}

    def list_files(self, message):
        """The engine's list is as good, but in another order, which custom code can see."""
        files = list(self.scan.get_files_to_scan(
            *message['paths'], should_scan_all_files=message['all'], root=message['root'],
        ))
        for file in files:
            try:
                file.encode()
            except UnicodeEncodeError:
                raise NotPorted(f'a file name that is not UTF-8 is not ported yet: {file!a}')
        return {'files': files}

    def json(self, message):
        self.apply(message['settings'])
        return {'plugins': json.loads(json.dumps(self.settings.get_settings().json()['plugins_used']))}

    def string(self, message):
        from detect_secrets.core.plugins import initialize
        from detect_secrets.main import scan_adhoc_string
        self.apply(message['settings'])
        self.connect_plugins()
        # The answer comes from another instance of the plugin.
        make = initialize.from_secret_type
        initialize.from_secret_type = lambda kind: self.connect(make(kind))
        return {'text': scan_adhoc_string(message['line'])}

    def scan_here(self, message):
        """The scans that the original runs in its main process, in order."""
        from detect_secrets.core.secrets_collection import SecretsCollection
        self.apply(message['settings'])
        self.allowlisted = message['how'] == 'allowlisted'
        secrets = SecretsCollection(message['root'])
        for file in message['files']:
            if self.allowlisted:
                for secret in self.scan.scan_for_allowlisted_secrets_in_file(file):
                    secrets[secret.filename].add(secret)
            else:
                secrets.scan_file(file)
        return {
            'found': [[name, plain(secret)] for name, found in secrets.data.items() for secret in found],
            'reached': self.reached,
        }

    def pool(self, message, channels):
        """`multiprocessing.Pool` with a program thread at the other end of each worker's pipes."""
        self.apply(message['settings'])
        config = self.settings.get_settings().json()
        if self.starter:
            import pickle
            # As `multiprocessing` hands it over: it need not be JSON.
            config = pickle.dumps(config).hex()
            self.starter.ask(op='pool', workers=message['workers'], root=message['root'], config=config,
                             folder=os.getcwd(), path=sys.path, environment=dict(os.environ))
            return {}
        flush()
        self.start_workers(message['workers'], config, message['root'], channels)
        return {}

    def start_workers(self, count: int, config, root: str, channels) -> None:
        for index in range(count):
            child = os.fork()
            if child:
                self.children.append(child)
            else:
                for other, (reading, writing) in enumerate(channels):
                    if other != index:
                        os.close(reading)
                        os.close(writing)
                os.close(self.channel.reading)
                os.close(self.channel.writing)
                self.channel = Channel(*channels[index])
                try:
                    close_stdin()
                    self.work(config, root)
                finally:
                    os._exit(0)
        for reading, writing in channels:
            os.close(reading)
            os.close(writing)
        channels.clear()

    def hire_nurse(self, channels) -> None:
        """Keeps a process that never runs custom code, to start workers that share nothing with this one."""
        down, up = os.pipe(), os.pipe()
        self.nurse_process = os.fork()
        if self.nurse_process:
            os.close(down[0])
            os.close(up[1])
            for pair in channels:
                for descriptor in pair:
                    os.close(descriptor)
            channels.clear()
            self.starter = Channel(up[0], down[1])
            return
        try:
            for descriptor in (down[1], up[0], self.channel.reading, self.channel.writing):
                os.close(descriptor)
            self.channel = Channel(down[0], up[1])
            while True:
                message, _ = self.channel.receive()
                if message['op'] == 'pool':
                    os.chdir(message['folder'])
                    sys.path[:] = message['path']
                    os.environ.clear()
                    os.environ.update(message['environment'])
                    self.start_workers(message['workers'], message['config'], message['root'], channels)
                else:
                    self.join(message)
                self.channel.send({})
        except (Gone, OSError, KeyboardInterrupt):
            pass
        finally:
            os._exit(0)

    def dismiss_nurse(self) -> None:
        if self.starter:
            os.close(self.starter.writing)
            os.waitpid(self.nurse_process, 0)

    def join(self, message):
        """Waits for the workers, so that what they print comes before what is printed next."""
        if self.starter:
            self.starter.ask(op='join')
        while self.children:
            try:
                os.waitpid(self.children.pop(), 0)
            except ChildProcessError:
                pass
        return {}

    def work(self, config, root: str) -> None:
        if isinstance(config, str):
            import pickle
            config = pickle.loads(bytes.fromhex(config))
        self.settings.configure_settings_from_baseline(config)

        def scan(message):
            out = []
            for file in message['files']:
                try:
                    found = list(self.scan.scan_file(file))
                except Exception as error:
                    raise delivered(error)
                except (SystemExit, KeyboardInterrupt):
                    raise NotPorted('custom code ends the worker process, and the original then waits for it forever')
                out.append([[os.path.relpath(secret.filename, root or None), plain(secret)] for secret in found])
            return {'files': out}

        while True:
            try:
                message, _ = self.channel.receive()
            except (Gone, KeyboardInterrupt):
                # When a scan fails, the original kills its workers, and what they have not flushed is lost.
                return
            if 'files' not in message:
                flush()
                return
            try:
                self.channel.send(guarded(scan, message))
            except (OSError, KeyboardInterrupt):
                return


def flush() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except (AttributeError, ValueError):
            pass


def close_stdin() -> None:
    """What `multiprocessing` does in a new worker."""
    try:
        sys.stdin.close()
    except (OSError, ValueError, AttributeError):
        pass
    sys.stdin = open(os.open(os.devnull, os.O_RDONLY), encoding='utf-8', closefd=False)


def plain(secret):
    out = {
        'type': secret.type, 'filename': secret.filename, 'hash': secret.secret_hash,
        'line': secret.line_number, 'is_secret': secret.is_secret, 'is_verified': secret.is_verified,
        'value': secret.secret_value,
    }
    for name, value in out.items():
        fine = {
            'line': type(value) is int and 0 <= value < 1 << 63,
            'is_secret': value is None or type(value) is bool,
            'is_verified': type(value) is bool,
            'value': value is None or type(value) is str,
        }.get(name, type(value) is str)
        if not fine:
            raise NotPorted(f'a custom plugin made a secret whose {name} is {value!r}')
    return out


def describe(error: BaseException) -> str:
    """The exception as the last line of a traceback has it, then where in the user's code it came from."""
    import traceback
    lines = list(traceback.TracebackException(type(error), error, error.__traceback__).format_exception_only())
    # A syntax error comes with its place first.
    first = next((i for i, line in enumerate(lines) if not line.startswith(' ')), 0)
    name, colon, text = lines[first].rstrip('\n').partition(':')
    name = {'json.decoder.JSONDecodeError': 'JSONDecodeError'}.get(name, name)
    if isinstance(error, ValueError) and '.' in name:
        # The hook is silent about these, and knows them by this name.
        name = f'ValueError: {name}'
    frames = [
        frame for frame in traceback.extract_tb(error.__traceback__)
        if not frame.filename.startswith('<')
    ]
    parts = [name + colon + text, *lines[first + 1:], *traceback.format_list(frames), *lines[:first]]
    return '\n'.join(part.rstrip('\n') for part in parts)


def delivered(error: Exception) -> BaseException:
    """The exception as `multiprocessing` hands it from a worker to the main process."""
    import pickle
    from multiprocessing.pool import ExceptionWithTraceback
    from multiprocessing.pool import MaybeEncodingError
    try:
        data = pickle.dumps(error)
    except Exception as why:
        return MaybeEncodingError(why, ExceptionWithTraceback(error, error.__traceback__))
    try:
        out = pickle.loads(data).with_traceback(error.__traceback__)
        if isinstance(out, (AttributeError, NameError)):
            # It has lost its object, so Python doesn't suggest another name.
            out.name = None
        return out
    except Exception:
        raise NotPorted(
            f"custom code raises {type(error).__name__}, which can't be unpickled, and the original then waits forever",
        )


def guarded(function, message):
    from argparse import ArgumentTypeError
    try:
        return function(message)
    except ArgumentTypeError as error:
        if message.get('op') in ('plugins', 'filter'):
            return {'error': 'rejected', 'message': str(error)}
        return {'error': 'crash', 'message': describe(error)}
    except NotPorted as error:
        return {'error': 'unsupported', 'message': str(error)}
    except Crash as error:
        return {'error': 'crash', 'message': str(error)}
    except SystemExit as error:
        code = error.code
        if code is not None and not isinstance(code, int):
            print(code, file=sys.stderr)
            code = 1
        return {'error': 'exit', 'status': (code or 0) & 0xff}
    except KeyboardInterrupt as error:
        print(f'{sys.argv[0]}: {describe(error)}', file=sys.stderr)
        # What a shell reports for a program that SIGINT ended.
        return {'error': 'exit', 'status': 130}
    except Gone:
        os._exit(1)
    except BaseException as error:
        return {'error': 'crash', 'message': describe(error)}


def serve(reading: int, writing: int) -> None:
    channel = Channel(reading, writing)
    start, body = channel.receive()
    for descriptor in start['close']:
        os.close(descriptor)
    channels = [tuple(pair) for pair in start['workers']]
    for descriptor in (reading, writing, *(end for pair in channels for end in pair)):
        os.set_inheritable(descriptor, False)
    index, _, text = body.decode().partition('\n\n')
    sources = {}
    at = 0
    for line in index.split('\n'):
        name, size = line.split(' ')
        sources[name] = text[at:at + int(size)]
        at += int(size)
    install(sources)
    sys.argv = start['argv']

    bridge = Bridge(channel)
    bridge.load()
    if AFRESH and channels:
        bridge.hire_nurse(channels)
    if start['listed']:
        # `--disable-plugin` lists the plugins before a baseline is read, and the list is kept.
        from detect_secrets.core.plugins.util import get_mapping_from_secret_type_to_class
        get_mapping_from_secret_type_to_class()
    channel.send({'ready': True})
    operations = {
        'plugins': bridge.add_plugins, 'filter': bridge.check_filter, 'forget': bridge.forget, 'json': bridge.json, 'list': bridge.list_files,
        'string': bridge.string, 'scan': bridge.scan_here, 'pool': lambda m: bridge.pool(m, channels),
        'join': bridge.join, 'verbose': bridge.set_verbose,
    }
    while True:
        try:
            message, _ = channel.receive()
        except (Gone, KeyboardInterrupt):
            return bridge.dismiss_nurse()
        reply = guarded(operations[message['op']], message)
        # The program prints next.
        flush()
        try:
            channel.send(reply)
        except (OSError, KeyboardInterrupt):
            # The program is gone, for example after Ctrl-C.
            return bridge.dismiss_nurse()
