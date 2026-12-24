"""Our versions of upstream's scan functions, and the decision who scans.

Each call goes one of three ways. The first that can't differ from upstream is taken:

1. The library does it all. Every plugin and filter is upstream's own.
2. The library finds candidates, and upstream's code does the rest (`_mixed.py`). There is custom code, or
   something is to be verified, which only upstream's `requests` code does.
3. Upstream's function runs unchanged. Something of `detect_secrets` was replaced, log messages are wanted, or
   the library is not sure of a file.
"""
import json
import locale
import logging
import multiprocessing
import os
import re
import sys
import threading
import unicodedata
import warnings
from collections import Counter
from collections import deque
from contextlib import contextmanager
from contextlib import nullcontext
from functools import wraps
from importlib import import_module
from importlib.util import find_spec

from ._hook import LATE
from ._hook import load_late
from ._hook import WATCH

COUNTS = {'native': 0, 'mixed': 0, 'python': 0}
REASONS = Counter()

PLUGINS = {
    'ArtifactoryDetector', 'AWSKeyDetector', 'AzureStorageKeyDetector', 'BasicAuthDetector', 'CloudantDetector',
    'DiscordBotTokenDetector', 'GitHubTokenDetector', 'GitLabTokenDetector', 'Base64HighEntropyString',
    'HexHighEntropyString', 'IbmCloudIamDetector', 'IbmCosHmacDetector', 'IPPublicDetector', 'JwtTokenDetector',
    'KeywordDetector', 'MailchimpDetector', 'NpmDetector', 'OpenAIDetector', 'PrivateKeyDetector',
    'PypiTokenDetector', 'SendGridDetector', 'SlackDetector', 'SoftlayerDetector', 'SquareOAuthDetector',
    'StripeDetector', 'TelegramBotTokenDetector', 'TwilioKeyDetector',
}
INVALID_FILE = 'detect_secrets.filters.common.is_invalid_file'
BASELINE = 'detect_secrets.filters.common.is_baseline_file'
POLICY = 'detect_secrets.filters.common.is_ignored_due_to_verification_policies'
ALLOWLIST = 'detect_secrets.filters.allowlist.is_line_allowlisted'
WORD_LIST = 'detect_secrets.filters.wordlist.should_exclude_secret'
GIBBERISH = 'detect_secrets.filters.gibberish.should_exclude_secret'
PATTERNS = {
    'detect_secrets.filters.regex.should_exclude_file': '_get_file_exclusion_regex',
    'detect_secrets.filters.regex.should_exclude_line': '_get_line_exclusion_regex',
    'detect_secrets.filters.regex.should_exclude_secret': '_get_secret_exclusion_regex',
}
PLAIN = {
    ALLOWLIST, INVALID_FILE,
    *(f'detect_secrets.filters.heuristic.{name}' for name in (
        'is_sequential_string', 'is_potential_uuid', 'is_likely_id_string', 'is_non_text_file', 'is_templated_secret',
        'is_prefixed_with_dollar_sign', 'is_indirect_reference', 'is_lock_file', 'is_not_alphanumeric_string',
        'is_swagger_file',
    )),
}
# Filters that see a file or a line, before any that sees a secret.
BEFORE_SECRETS = {
    ALLOWLIST, INVALID_FILE, BASELINE,
    *(f'detect_secrets.filters.regex.should_exclude_{name}' for name in ('file', 'line')),
    *(f'detect_secrets.filters.heuristic.{name}' for name in (
        'is_non_text_file', 'is_indirect_reference', 'is_lock_file', 'is_swagger_file',
    )),
}
FILTERS = {*PLAIN, *PATTERNS, BASELINE, WORD_LIST, GIBBERISH}

# The versions of Unicode that `RARE` in src/api/careful.blood covers: Python 3.8 to 3.15.
UNICODE = {'12.1.0', '13.0.0', '14.0.0', '15.0.0', '15.1.0', '16.0.0', '17.0.0'}

# A class of PyYAML gets its own when a program adds something to it.
YAML_TABLES = {'yaml_constructors', 'yaml_multi_constructors', 'yaml_implicit_resolvers', 'yaml_path_resolvers'}

# How many scanners to keep. Each configuration needs its own.
KEPT = 16
# Files a thread takes at a time, and files worth another thread.
BATCH = 128
FILES_PER_THREAD = 32


class Unsure(Exception):
    """Upstream's code has to do it. The message says why."""


def give_up(why: str) -> None:
    COUNTS['python'] += 1
    REASONS[why] += 1


def is_loading_replaced() -> bool:
    return (re.compile, os.stat, os.path.join, os.path.splitext) != WATCH.loading


def catch_up() -> None:
    """Loads what upstream's scans would have loaded by now, before processes start that run upstream's code.

    They inherit it. Otherwise each would need 14 ms for it. That is not only slow: if a file raises an error,
    `scan_files` keeps the secrets of the files that were done before, and that would change which those are.
    """
    if not OWED or multiprocessing.get_start_method() != 'fork':
        return
    # Whatever is replaced right now must not end up in what stays.
    if is_loading_replaced():
        return
    if not WATCH.is_clean_in(r'detect_secrets\.(transformers|types|util|filters)\b'):
        for name in ('yaml', 'configparser') if 'files' in OWED else ():
            import_module(name)
        return
    if 'files' in OWED:
        module('transformers').get_transformers()
    if 'yaml' in OWED:
        module('transformers.yaml')._yaml_comment_regex()
    heuristic, allowlist = module('filters.heuristic'), module('filters.allowlist')
    for path, name in LAZY.items():
        if path in OWED:
            getattr(heuristic, name)()
    comments = allowlist._get_comment_tuples()
    for owed, some in ('any comment', comments), ('yaml comment', comments[:1]):
        for comment in some if owed in OWED else ():
            for nextline in (False, True):
                allowlist.get_allowlist_regexes(comment_tuple=comment, nextline=nextline)
    OWED.clear()


# What upstream's code would have loaded by now, had the library not done its work: 'files' for what reads them, 'yaml'
# for its part about YAML, paths of filters, and the comments that an allowlisted line can have.
OWED = set()

# The filters that load a pattern when they are first called.
LAZY = {
    f'detect_secrets.filters.heuristic.{name}': pattern for name, pattern in (
        ('is_potential_uuid', '_get_uuid_regex'),
        ('is_likely_id_string', '_get_id_detector_regex'),
        ('is_indirect_reference', '_get_indirect_reference_regex'),
        ('is_swagger_file', '_get_swagger_regex'),
    )
}
# These look at secrets, and the second only at those of plugins that are not just a list of patterns.
UUID, ID, LINE, FILE = LAZY
OTHER_KINDS = {'Base64 High Entropy String', 'Hex High Entropy String', 'Secret Keyword'}


def owe(paths, filename: str, kinds: set) -> None:
    """Notes what upstream would have loaded for a scan with these filters that found these kinds of secrets.

    Secrets that a filter dropped are not known here, so it can be a little less than upstream has loaded."""
    is_yaml = os.path.splitext(filename)[1] == '.yaml'
    if filename:
        OWED.add('files')
        if filename.endswith(('.yaml', '.yml', '.eyaml')):
            OWED.add('yaml')
        OWED.update({FILE, LINE}.intersection(paths))
    if kinds:
        OWED.update({UUID}.intersection(paths))
        if kinds & OTHER_KINDS:
            OWED.update({ID}.intersection(paths))
    if (filename or kinds) and ALLOWLIST in paths:
        OWED.add('yaml comment' if is_yaml else 'any comment')


class Native:
    """The library, and what it was last asked to scan with."""

    def __init__(self) -> None:
        self.library = None
        self.missing = False
        self.scanners = {}
        # What `read_plugins`, `words_of` and `model_of` worked out last.
        self.plugins = self.words = self.model = None
        self.classes = None
        self.yaml_version = None

    def load(self):
        """:raises: Unsure"""
        if self.library is None:
            if self.missing:
                raise Unsure('no library')
            from . import _native
            try:
                self.library = _native.load()
            except OSError as error:
                self.missing = True
                warnings.warn(f'bloody-secrets runs at the speed of the original: {error}', RuntimeWarning, stacklevel=2)
                raise Unsure('no library')
        return self.library

    def scanner(self, plugins: tuple, filters: tuple):
        """`plugins` and `filters` hold a name and options for each, as tuples.

        :raises: Unsure
        """
        from . import _native
        if not _native.has_stack():
            raise Unsure('small stack')
        key = plugins, filters, get_digits()
        try:
            found = self.scanners[key]
        except KeyError:
            library = self.load()
            config = {'plugins': [[name, dict(options)] for name, options in plugins], 'filters': []}
            for path, options in filters:
                options = dict(options)
                for name in ('words', 'model'):
                    if name in options:
                        config[name] = options.pop(name)
                config['filters'].append([path, options])
            config['rare'] = unicodedata.unidata_version != '15.0.0'
            config['merges'] = not re.match(r'6\.0(\.[1-3])?$', NATIVE.yaml_version)
            config['unknown'] = unicodedata.unidata_version not in UNICODE
            config['digits'] = key[2] != 4300
            while len(self.scanners) >= KEPT:
                try:
                    del self.scanners[next(iter(self.scanners))]
                except (KeyError, RuntimeError):
                    # Another thread was faster.
                    pass
            found = _native.Scanner(library, json.dumps(config).encode())
            try:
                found.free.append(found.take())
            except _native.Refused:
                found = None
            self.scanners[key] = found
        if found is None:
            raise Unsure('settings')
        return found


NATIVE = Native()
get_digits = getattr(sys, 'get_int_max_str_digits', lambda: 0)


def module(name: str):
    name = f'detect_secrets.{name}'
    try:
        return WATCH.modules[name]
    except KeyError:
        # Upstream loads many of its modules only when it needs them.
        found = import_module(name)
        # It may have come in a way that wasn't noticed. `check` and `plan` then leave the scan to upstream's code.
        return WATCH.modules.get(name, found)


def is_usual_yaml() -> bool:
    """Whether PyYAML reads files as the library does. Programs can teach `SafeLoader` new tags, and older versions
    read some numbers differently."""
    yaml = sys.modules.get('yaml')
    if yaml is None:
        # Upstream's code would load it now, which takes longer than all the rest.
        if NATIVE.yaml_version is None:
            try:
                with open(find_spec('yaml').origin, encoding='utf-8') as f:
                    found = re.search(r"^__version__ = '(.+)'$", f.read(), re.M)
            except Exception:
                # It isn't there, or not a file. Upstream's code will load it or fail.
                return False
            NATIVE.yaml_version = found[1] if found else ''
        return NATIVE.yaml_version.startswith('6.0')
    try:
        NATIVE.yaml_version = yaml.__version__
        return (
            yaml.__version__.startswith('6.0') and YAML_TABLES.isdisjoint(vars(yaml.SafeLoader))
            and len(yaml.constructor.SafeConstructor.yaml_constructors) == 13
            and len(yaml.resolver.Resolver.yaml_implicit_resolvers) == 30
        )
    except AttributeError:
        return False


def check_modules() -> None:
    """:raises: Unsure"""
    if WATCH.knows_all():
        return
    if 'files' in OWED and not WATCH.modules.keys() >= set(LATE) and not is_loading_replaced():
        # Upstream would have loaded them for an earlier scan, before the program changed how modules are loaded.
        try:
            load_late()
        except Exception:
            # Upstream's code will load them.
            pass
        if WATCH.knows_all():
            return
    raise Unsure('a module was loaded in another way')


def check() -> None:
    """Whether the library may be asked at all.

    :raises: Unsure
    """
    check_modules()
    if not WATCH.is_clean():
        raise Unsure(WATCH.spoiled or 'something was replaced')
    if module('core.scan').log.isEnabledFor(logging.INFO):
        raise Unsure('log messages')
    if locale.getpreferredencoding(False).lower() not in ('utf-8', 'utf8'):
        raise Unsure('locale')
    if NATIVE.missing:
        raise Unsure('no library')
    if not is_usual_yaml():
        raise Unsure('PyYAML')


def check_names(names: list) -> None:
    """:raises: Unsure"""
    if set(map(type, names)) - {str}:
        raise Unsure('file name')
    text = ''.join(names)
    try:
        text.encode()
    except UnicodeEncodeError:
        raise Unsure('file name')
    if '\0' in text:
        raise Unsure('file name')


# Settings


def read_plugins(plugins) -> tuple:
    """The name and options of each plugin, `None` for one that is not upstream's."""
    ids, states = [id(p) for p in plugins], [vars(p) for p in plugins]
    last = NATIVE.plugins
    if last and last[0] == ids and last[1] == states:
        return last[2]
    if NATIVE.classes is None or len(NATIVE.classes) < len(PLUGINS):
        NATIVE.classes = {
            value: name
            for path, module in WATCH.modules.items() if path.startswith('detect_secrets.plugins.')
            for name, value in vars(module).items() if name in PLUGINS and value.__module__ == path
        }
    found = tuple(read_plugin(plugin) for plugin in plugins)
    names = [entry and entry[0] for entry in found]
    # The library tells plugins apart by their names. If there are two of a kind, upstream's code runs them.
    found = tuple(entry if names.count(name) == 1 else None for entry, name in zip(found, names))
    # Keeps the plugins alive, so that no other gets the same id.
    NATIVE.plugins = ids, [dict(state) for state in states], found, tuple(plugins)
    return found


def read_plugin(plugin):
    name = NATIVE.classes.get(type(plugin))
    state = vars(plugin)
    if name is None:
        return None
    if name.endswith('HighEntropyString'):
        limit = state.get('entropy_limit')
        fresh = vars(type(plugin)(limit)) if type(limit) in (int, float) and 0 <= limit <= 8 else None
        return (name, (('limit', limit),)) if state == fresh else None
    if name == 'KeywordDetector':
        pattern = state.get('keyword_exclude')
        if len(state) != 1 or pattern is None:
            return (name, ()) if state == {'keyword_exclude': None} else None
        fresh = vars(type(plugin)(pattern.pattern)) if type(pattern).__name__ == 'Pattern' else None
        return (name, (('keyword_exclude', pattern.pattern),)) if state == fresh else None
    return None if state else (name, ())


def path_of(function):
    """The path of one of upstream's own filters that the library knows, or `None`."""
    path = f'{getattr(function, "__module__", None)}.{getattr(function, "__name__", None)}'
    if path not in FILTERS:
        return None
    name, _, attribute = path.rpartition('.')
    return path if name in WATCH.modules and vars(WATCH.modules[name]).get(attribute) is function else None


def is_loaded(settings) -> bool:
    """Whether loading the filters again would find the same functions."""
    get_filters = module('settings').get_filters
    if not get_filters.cache_info().currsize:
        return False
    functions = get_filters()
    if len(functions) != len(settings.filters):
        return False
    return all(getattr(f, 'path', None) == path and path_of(f) == path for f, path in zip(functions, settings.filters))


def load_filters() -> tuple:
    """Upstream's filter functions, and the path of each if it is one the library knows.

    :raises: Unsure
    """
    settings = module('settings')
    functions = settings.get_filters()
    if [getattr(f, 'path', None) for f in functions] != list(settings.get_settings().filters):
        # The settings have changed without `cache_clear`, and upstream notices only at some places. Or a filter
        # can't be loaded, which upstream logs each time it tries.
        raise Unsure('filters')
    return functions, [path_of(f) for f in functions]


def read_filters(paths: list) -> tuple:
    """The path and options of each filter, `None` for one the library doesn't have.

    :raises: Unsure
    """
    return tuple(path and ((path, ()) if path in PLAIN else read_filter(path)) for path in paths)


def read_filter(path: str):
    config = module('settings').get_settings().filters.get(path)
    if config is None:
        raise Unsure('settings')
    if path in PATTERNS:
        cached = getattr(module('filters.regex'), PATTERNS[path])
        # The filter keeps what it read first.
        if cached.cache_info().currsize:
            patterns = [p.pattern for p in cached()]
        else:
            patterns = config.get('pattern')
        if type(patterns) is not list or not all(type(p) is str for p in patterns):
            raise Unsure('settings')
        try:
            for pattern in patterns:
                # Python keeps what it compiled.
                re.compile(pattern)
        except Exception:
            # Not only `re.error`: a number can be too large, or the brackets too deep.
            raise Unsure('settings')
        return path, (('pattern', Texts(patterns)),)
    if path == BASELINE:
        cached = module('filters.common')._get_baseline_filename
        name = cached() if cached.cache_info().currsize else config.get('filename')
        if type(name) is not str:
            raise Unsure('settings')
        return path, (('filename', name),)
    if path == WORD_LIST:
        return read_words(module('filters.wordlist').get_automaton)
    return read_model(module('filters.gibberish').get_model, config.get('limit'))


class Texts(list):
    """A list that can be part of a key. It is never changed."""

    def __hash__(self) -> int:
        return hash(tuple(self))


def read_words(get_automaton):
    if not get_automaton.cache_info().currsize:
        raise Unsure('settings')
    return words_of(get_automaton())


class Words:
    """Tells whether anything has changed in a list of words, in no time however long it is."""

    def __init__(self, automaton) -> None:
        self.automaton = automaton
        try:
            # Fails after the first change.
            self.iterator = automaton.iter('')
        except AttributeError:
            self.iterator = None

    def are_in(self, automaton) -> bool:
        if automaton is not self.automaton or self.iterator is None:
            return False
        try:
            return next(self.iterator, None) is None
        except ValueError:
            return False


def words_of(automaton):
    import ahocorasick
    if type(automaton) is not ahocorasick.Automaton or automaton.kind != ahocorasick.AHOCORASICK:
        raise Unsure('settings')
    last = NATIVE.words
    if last and last[0].are_in(automaton):
        return last[1]
    # Before reading them.
    version = Words(automaton)
    words = '\n'.join(automaton.keys())
    if any(w != w.lower().strip() or len(w.splitlines()) != 1 for w in words.split('\n')):
        raise Unsure('settings')
    found = WORD_LIST, (('file_name', '-'), ('min_length', 0), ('words', words))
    NATIVE.words = version, found
    return found


def read_model(get_model, limit):
    if sys.version_info < (3, 12) or not get_model.cache_info().currsize:
        # Python 3.12 adds up more exactly, and the library does the same.
        return None
    return model_of(get_model(), limit)


def version_of(model) -> tuple:
    """What differs once a model has changed. Its functions that change counts also drop the third."""
    state = vars(model)
    return state.get('charset'), state.get('ngram_size'), id(state.get('_normalized_model'))


def model_of(model, limit):
    if type(model).__module__ != 'gibberish_detector.model' or type(limit) not in (int, float) or not model.data:
        return None
    fresh, version = model.normalize(), version_of(model)
    last = NATIVE.model
    if not last or last[0] != version:
        # Keeps `fresh`, so that no other gets its id.
        last = NATIVE.model = version, json.dumps(model.json()), fresh
    return GIBBERISH, (('limit', limit), ('model', last[1]))


def is_cold(filters: tuple, *names: str) -> bool:
    """Whether one of these filters, by the last word of their names, has yet to read its settings."""
    for path, options in filters:
        if options and path.rpartition('_')[2] in names:
            if path == BASELINE:
                cached = module('filters.common')._get_baseline_filename
            elif path in PATTERNS:
                cached = getattr(module('filters.regex'), PATTERNS[path])
            else:
                continue
            if not cached.cache_info().currsize:
                return True
    return False


# These filters read their settings on their first call and keep them, even if the settings then change. The library has
# called them in its own way, so they have to be called just when upstream's scan would have been the first to.


def warm_lines(filters: tuple, filename: str, allowlisted: bool) -> None:
    """Goes through a file as upstream does until its line filter is called."""
    if not is_cold(filters, 'line'):
        return
    scan = module('core.scan')
    if scan._is_filtered_out(required_filter_parameters=['filename'], filename=filename):
        return
    try:
        lines = next(scan._get_lines_from_file(filename), ())
    except OSError:
        return
    content = [line.rstrip() for line in lines]
    for number, line in enumerate(content, 1):
        known = {'filename': filename, 'line': line}
        context = scan.get_code_snippet(content if allowlisted else lines, number)
        if allowlisted:
            if not scan.is_line_allowlisted(**known, context=context):
                continue
        else:
            known['context'] = context
        scan._is_filtered_out(required_filter_parameters=['line'], **known)
        if not is_cold(filters, 'line'):
            return


def warm_secrets(entries: tuple, filters: tuple, has_found: bool, finds) -> None:
    """`finds` says whether a scanner finds anything."""
    if not is_cold(filters, 'secret'):
        return
    if not has_found:
        # Did anything get as far as that filter?
        at = next(i for i, (path, _) in enumerate(filters) if path in PATTERNS and path.endswith('_secret'))
        first = tuple(f for i, f in enumerate(filters) if i < at or f[0] in BEFORE_SECRETS)
        if not finds(NATIVE.scanner(entries, first)):
            return
    module('filters.regex').should_exclude_secret('')


def plan(plugins: tuple, filters: tuple):
    """A scanner that needs no help, or `None` if there is custom code, a plugin twice, or something to verify.

    :raises: Unsure
    """
    # Plugins and filters have been loaded since `check`.
    check_modules()
    # Answers only name the type of a plugin, so there must be one of each.
    if None in plugins or None in filters or len({name for name, _ in plugins}) < len(plugins):
        return None
    return NATIVE.scanner(plugins, filters)


def get_plugins(name: str):
    """What upstream's functions begin with. `None` if they end there, too."""
    settings = module('settings')
    try:
        return settings.get_plugins() or None
    except FileNotFoundError:
        if name != 'scan_file':
            raise
        say(name, logging.ERROR, 'Unable to load plugins!')
        return ()


def say(name: str, level: int, message: str) -> None:
    """Logs as if upstream's function did."""
    log = module('core.scan').log
    if log.isEnabledFor(level):
        code = getattr(module('core.scan'), name).__wrapped__.__code__
        log.handle(log.makeRecord(log.name, level, code.co_filename, code.co_firstlineno, message, (), None, name))


# Our versions of upstream's functions. `REPLACE` puts them in when a module has loaded.


@contextmanager
def upstream_functions():
    """Puts upstream's own scan functions back, for processes that start meanwhile. Other threads get the same results
    from them."""
    scan = module('core.scan')
    # Not what a program has put there instead.
    ours = {name: value for name, value in REPLACED.items() if getattr(scan, name, None) is value}
    for name, value in ours.items():
        setattr(scan, name, value.__wrapped__)
    try:
        yield
    finally:
        for name, value in ours.items():
            setattr(scan, name, value)


# Our functions that are in upstream's `scan` module.
REPLACED = {}


def has_allowlisted(scan, filename: str) -> bool:
    """Whether upstream gets past `is_line_allowlisted` in this file, and so loads its filters."""
    try:
        with open(filename, 'rb') as f:
            if not re.search(rb'(?i)(allow|white)list', f.read()):
                return False
        lines = [line.rstrip() for line in next(scan._get_lines_from_file(filename))]
    except (OSError, StopIteration):
        return False
    return any(
        scan.is_line_allowlisted(filename=filename, line=line, context=scan.get_code_snippet(lines, number))
        for number, line in enumerate(lines, 1)
    )


def replace_scan(scan) -> None:
    from_file, from_line, from_diff = scan.scan_file, scan.scan_line, scan.scan_diff
    allowlisted = scan.scan_for_allowlisted_secrets_in_file

    @wraps(from_file)
    def scan_file(filename):
        yield from scan_one(from_file, filename, False)

    @wraps(allowlisted)
    def scan_for_allowlisted_secrets_in_file(filename):
        yield from scan_one(allowlisted, filename, True)

    def scan_one(upstream, filename, allowlisted: bool):
        name, why = upstream.__name__, None
        try:
            check()
            check_names([filename])
            # From here on, upstream's function must not run after anything that it would repeat visibly.
            plugins = get_plugins(name)
            if not plugins:
                if plugins is None:
                    yield from upstream(filename)
                return
            functions, paths = load_filters()
            entries = read_plugins(plugins)
            filters = read_filters([p for p in paths if not (allowlisted and p == ALLOWLIST)])
            scanner = plan(entries, filters)
            if scanner is None:
                from . import _mixed
                COUNTS['mixed'] += 1
                kinds = set()
                owe(paths, filename, kinds)
                for secret in _mixed.scan_file(filename, entries, functions, paths, allowlisted):
                    if secret.type not in kinds:
                        kinds.add(secret.type)
                        owe(paths, filename, kinds)
                    try:
                        yield secret
                    except OSError:
                        # Thrown in by the program. See below.
                        say(name, logging.WARNING, f'Unable to open file: {filename}')
                        return
                return
            if is_cold(filters, 'file') and scan._is_filtered_out(['filename'], filename=filename):
                COUNTS['native'] += 1
                return
            from . import _native

            def ask(scanner):
                answer = json.loads(scanner.run(
                    NATIVE.library.bloody_files, filename.encode() + b'\0', len(filename.encode()) + 1,
                    _native.ALLOWLISTED if allowlisted else 0,
                ))
                if answer and answer[0][1] == 2:
                    raise Unsure('file')
                return answer[0][1] if answer else None

            found = ask(scanner)
            if found != 1:
                warm_secrets(entries, filters, bool(found), ask)
                warm_lines(filters, filename, allowlisted)
        except Unsure as error:
            why = str(error)
        # Not above, as errors in upstream's code would then have `Unsure` as their context.
        if why is not None:
            give_up(why)
            yield from upstream(filename)
            return
        COUNTS['native'] += 1
        if found is None:
            return
        owe(paths, filename, {kind for _, kind, _ in found} if type(found) is list else set())
        if found == 1:
            say(name, logging.WARNING, f'Unable to open file: {filename}')
            return
        if allowlisted:
            scan.get_settings().disable_filters(ALLOWLIST)
            scan.get_filters.cache_clear()
            if found or has_allowlisted(scan, filename):
                scan.get_filters()
        if not found:
            return
        from . import _live
        try:
            yield from _live.hand_out(filename, found, _live.FileLines(filename, allowlisted))
        except OSError:
            # From custom code that the program has added since the scan began, or thrown in by the program. Upstream
            # takes it for an error of the file.
            say(name, logging.WARNING, f'Unable to open file: {filename}')

    @wraps(from_line)
    def scan_line(line):
        why = None
        try:
            check()
            if type(line) is not str:
                raise Unsure('line')
            try:
                text = line.encode()
            except UnicodeEncodeError:
                raise Unsure('line')
            # Upstream does this first, too, so it doesn't matter if it does it again.
            settings = scan.get_settings()
            if INVALID_FILE in settings.filters or not is_loaded(settings):
                settings.disable_filters(INVALID_FILE)
                scan.get_filters.cache_clear()
            try:
                plugins = scan.get_plugins()
            except Exception:
                # As above.
                scan.get_filters.cache_clear()
                raise
            entries = read_plugins(plugins)
            filters = read_filters([p if p in FILTERS else None for p in settings.filters])
            scanner = plan(entries, filters)
            if scanner is None:
                raise Unsure('custom code in scan_line')

            def ask(scanner):
                return json.loads(scanner.run(NATIVE.library.bloody_line, text, len(text)))

            reached, found = ask(scanner)
            if reached:
                warm_secrets(entries, filters, bool(found), lambda scanner: ask(scanner)[1])
        except Unsure as error:
            why = str(error)
        if why is not None:
            give_up(why)
            yield from from_line(line)
            return
        COUNTS['native'] += 1
        owe(settings.filters, '', {kind for kind, _ in found})
        if reached:
            scan.get_filters()
        else:
            scan.get_filters.cache_clear()
        if not found:
            return
        from . import _live
        rest = _live.Rest('adhoc-string-scan', [(0, line)], [line], enable_eager_search=True)
        yield from _live.hand_out(rest.filename, [(0, *item) for item in found], lambda *_: (rest, 0))

    @wraps(from_diff)
    def scan_diff(diff):
        why = None
        try:
            check()
            plugins = get_plugins('scan_diff')
            if not plugins:
                raise Unsure('no plugins')
        except Unsure as error:
            why = str(error)
        if why is not None:
            give_up(why)
            yield from from_diff(diff)
            return
        from . import _mixed
        # Upstream's code reads the diff. It loads the filters when it gets to the first file.
        counted = False
        for filename, lines in scan._get_lines_from_diff(diff):
            why = None
            try:
                # The caller may have changed the settings since the last file.
                check()
                if not scan.get_plugins.cache_info().currsize:
                    # Upstream loads them only for a line that no filter drops.
                    raise Unsure('settings')
                scanner = diff_scanner()
            except Unsure as error:
                why = str(error)
            if why is not None:
                if not counted:
                    give_up(why)
                yield from scan._process_line_based_plugins(lines, filename=filename)
            else:
                COUNTS['mixed'] += not counted
                yield from _mixed.scan_lines(lines, filename, scanner)
            counted = True

    def diff_scanner():
        """:raises: Unsure"""
        entries = read_plugins(scan.get_plugins())
        _, paths = load_filters()
        if None in entries or None in paths:
            raise Unsure('custom code in scan_diff')
        read_filters(paths)
        check_modules()
        return NATIVE.scanner(entries, ())

    for function in (scan_file, scan_line, scan_diff, scan_for_allowlisted_secrets_in_file):
        REPLACED[function.__name__] = function
        setattr(scan, function.__name__, function)


def replace_collection(collection) -> None:
    kind = collection.SecretsCollection
    upstream = kind.scan_files
    pool = multiprocessing.Pool

    @wraps(upstream)
    def scan_files(self, *filenames, num_processors=None):
        if len(filenames) == 1:
            upstream(self, *filenames, num_processors=num_processors)
            return
        why = None
        try:
            check()
            if multiprocessing.Pool != pool:
                raise Unsure('something was replaced')
            if num_processors and (type(num_processors) is not int or num_processors < 1):
                raise Unsure('num_processors')
            settings = module('settings')
            # Upstream's first step. What it raises, it raises here.
            config = settings.get_settings().json()
            if not settings.get_plugins():
                raise Unsure('no plugins')
            names = list(filenames)
            if self.root != '':
                try:
                    names = [os.path.join(self.root, filename) for filename in filenames]
                except (TypeError, ValueError):
                    raise Unsure('file name')
            check_names(names)
            entries = read_plugins(settings.get_plugins())
            check_child_plugins(entries)
            filters = read_child_filters(config)
            scanner = plan(entries, filters)
            if scanner is None:
                # The child processes come back here with one file each.
                raise Unsure('custom code in scan_files')
            answers = scan_all(scanner, names, num_processors or multiprocessing.cpu_count())
            if any(cannot_be_read(names[index]) for index, found in answers if found == 2):
                raise Unsure('file')
        except Unsure as error:
            why = str(error)
        if why is not None:
            give_up(why)
            # An error in one process stops the others. How far they get until then, and so which secrets are kept,
            # depends on the time each file takes. So that must be upstream's time.
            raises = (
                any(type(name) is not str or '\0' in name for name in filenames)
                or will_raise(self.root, filenames, num_processors)
            )
            catch_up()
            from . import _pool
            with upstream_functions() if raises else nullcontext():
                _pool.with_this_pool(upstream, collection)(self, *filenames, num_processors=num_processors)
            return
        COUNTS['native'] += 1
        rest = []
        for index, found in answers:
            name = names[index]
            if found == 2 or found == 1 and module('core.scan').log.isEnabledFor(logging.WARNING):
                rest.append(name)
            elif found != 1 and found:
                secrets = self[os.path.relpath(name, self.root)]
                for line_number, type_, value in found:
                    secrets.add(collection.PotentialSecret(
                        type=type_, filename=name, secret=value, line_number=line_number,
                    ))
        if rest:
            # As upstream does it, for the files that only its code can scan.
            REASONS['file'] += len(rest)
            catch_up()
            from . import _pool
            with _pool.make_pool(
                processes=min(num_processors or multiprocessing.cpu_count(), len(rest)),
                initializer=collection.configure_settings_from_baseline,
                initargs=(config,),
            ) as p:
                for secrets in p.imap_unordered(collection._scan_file_and_serialize, rest):
                    for secret in secrets:
                        self[os.path.relpath(secret.filename, self.root)].add(secret)

    kind.scan_files = scan_files


def will_raise(root, filenames: tuple, most) -> bool:
    """Whether upstream's code can't read one of these files, whatever custom code says about it, or raises an error
    because of the settings."""
    try:
        check()
        if settings_raise():
            return True
        names = [name for name in (os.path.join(root, name) for name in filenames) if os.path.isfile(name)]
        check_names(names)
        # Any plugin will do, as this is about how files are read.
        answers = scan_all(NATIVE.scanner((('PrivateKeyDetector', ()),), ()), names, most or multiprocessing.cpu_count())
    except (Unsure, TypeError, ValueError):
        return False
    return any(cannot_be_read(names[index]) for index, found in answers if found == 2)


def settings_raise() -> bool:
    """Whether the processes that upstream starts can't make a plugin or use a pattern of the settings. If they can't
    load a word list or a model, they never get to a file."""
    settings = module('settings').get_settings()
    classes = {name: kind for kind, name in (NATIVE.classes or {}).items()}
    for name, options in settings.plugins.items():
        if name in classes:
            try:
                classes[name](**options)
            except Exception:
                return True
    forked = multiprocessing.get_start_method() == 'fork'
    for path in PATTERNS.keys() & settings.filters.keys():
        # What this process has compiled is there in one that is forked.
        if forked and getattr(module('filters.regex'), PATTERNS[path]).cache_info().currsize:
            continue
        try:
            for pattern in settings.filters[path]['pattern']:
                re.compile(pattern)
        except TypeError:
            # Upstream then goes on without the filter.
            pass
        except Exception:
            return True
    return False


def cannot_be_read(name: str) -> bool:
    """Whether upstream's code raises an error when it reads this file. The library is not sure about it."""
    read = module('transformers').get_transformed_file
    try:
        with open(name) as f:
            read(f)
            f.seek(0)
            read(f, use_eager_transformers=True)
    except (OSError, UnicodeDecodeError):
        # Upstream skips such a file.
        pass
    except Exception:
        return True
    return False


def check_child_plugins(entries: tuple) -> None:
    """The processes that upstream starts make their plugins from the settings. Those of this process can be others,
    if a program has changed the list, one of them, or the settings since.

    :raises: Unsure
    """
    # Not with upstream's own function, which would leave something in this process.
    classes = {name: kind for kind, name in NATIVE.classes.items()}
    try:
        fresh = [classes[name](**options) for name, options in module('settings').get_settings().plugins.items()]
    except Exception:
        raise Unsure('settings')
    if tuple(map(read_plugin, fresh)) != entries:
        raise Unsure('settings')


def read_child_filters(config: dict) -> tuple:
    """The filters of the processes that upstream starts. They configure themselves from `config`, on top of
    what they inherit if they are forked.

    :raises: Unsure
    """
    settings = module('settings')
    configured = {path: {} for path in settings.Settings.DEFAULT_FILTERS}
    for entry in config['filters_used']:
        configured[entry['path']] = entry
    forked = multiprocessing.get_start_method() == 'fork'
    found = []
    for path, options in configured.items():
        if path in PLAIN:
            found.append((path, ()))
        elif path in PATTERNS or path == BASELINE:
            if forked:
                found.append(read_filter(path))
            elif path == BASELINE and type(options.get('filename')) is str:
                found.append((path, (('filename', options['filename']),)))
            elif path in PATTERNS and type(options.get('pattern')) is list:
                found.append((path, (('pattern', Texts(options['pattern'])),)))
            else:
                raise Unsure('settings')
        elif path == WORD_LIST or path == GIBBERISH:
            if set(options) - {'path', 'min_length', 'file_name', 'file_hash', 'limit', 'model'}:
                raise Unsure('settings')
            try:
                found.append((child_words if path == WORD_LIST else child_model)(options, forked))
            except Unsure:
                raise
            except Exception:
                # Upstream's child processes would fail, each in the same way.
                raise Unsure('settings')
        else:
            return None,
    return tuple(found)


def child_words(options: dict, forked: bool):
    import ahocorasick
    get_automaton = module('filters.wordlist').get_automaton
    automaton = ahocorasick.Automaton()
    if forked and get_automaton.cache_info().currsize:
        for word in get_automaton().keys():
            automaton.add_word(word, word)
    with open(options['file_name']) as f:
        for line in f.readlines():
            line = line.lower().strip()
            if len(line) >= options['min_length']:
                automaton.add_word(line, line)
    automaton.make_automaton()
    return words_of(automaton)


def child_model(options: dict, forked: bool):
    if sys.version_info < (3, 12):
        raise Unsure('gibberish filter')
    from copy import deepcopy
    from gibberish_detector import serializer
    from gibberish_detector.model import Model
    gibberish = module('filters.gibberish')
    model = Model(charset='')
    if forked and gibberish.get_model.cache_info().currsize:
        # Each child merges the file into what it has inherited, which changes the scores.
        model = deepcopy(gibberish.get_model())
    with open(options.get('model') or os.path.join(gibberish.__path__[0], 'rfc.model')) as f:
        model.update(serializer.deserialize(f.read()))
    found = model_of(model, options['limit'])
    if found is None:
        raise Unsure('settings')
    return found


def scan_all(scanner, names: list, most: int) -> list:
    """What is to say about `names`, as `bloody_files` puts it, in their order.

    Threads of Python call the library, which lets the others run meanwhile. They are gone when this returns, so
    the program can fork.
    """
    from . import _native
    try:
        usable = len(os.sched_getaffinity(0))
    except AttributeError:
        usable = os.cpu_count() or 1
    count = min(most, usable, len(names) // FILES_PER_THREAD + 1)
    batches = deque(range(0, len(names), BATCH))
    answers, errors = {}, []

    def work() -> None:
        # The program decides how much stack new threads get. This one is known to have enough.
        if not _native.has_stack():
            return
        try:
            session = scanner.take()
            while not errors:
                try:
                    start = batches.popleft()
                except IndexError:
                    break
                text = '\0'.join([*names[start:start + BATCH], '']).encode()
                answers[start] = session.ask(session.library.bloody_files, text, len(text), 0)
            scanner.give_back(session)
        except BaseException as error:
            errors.append(error)

    threads = []
    try:
        for _ in range(count - 1):
            thread = threading.Thread(target=work, name='bloody-secrets', daemon=True)
            try:
                thread.start()
            except RuntimeError:
                # No more threads to be had.
                break
            threads.append(thread)
        work()
    except BaseException as error:
        errors.append(error)
        raise
    finally:
        for thread in threads:
            thread.join()
    for error in errors:
        raise Unsure('settings') if isinstance(error, _native.Refused) else error
    return [(start + index, found) for start in sorted(answers) for index, found in json.loads(answers[start])]


REPLACE = {
    'detect_secrets.core.scan': replace_scan,
    'detect_secrets.core.secrets_collection': replace_collection,
}
