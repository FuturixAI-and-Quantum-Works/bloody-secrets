#!/usr/bin/env python3
"""Random programs that use `detect_secrets` from Python, run with the original and with bloody-secrets.

    .venv-extras/bin/python tools/api_gate.py --ours VENV/bin/python [--cases 2000] [--seed 0] [--jobs 8]
    .venv-extras/bin/python tools/api_gate.py --image python:3.8-slim --wheel dist/NAME.whl

With `--settings`, the programs mostly change settings, plugins, filters and caches, between calls and while they go
through the results of one, and then scan files known to hold secrets.

Everything a program can see must be the same: results and their order, exceptions, log messages, what custom code
was called with, and the settings and caches afterwards. `api_run.py` runs the programs. With `--image`, both
packages are installed in that Docker image, to compare them on another Python.

Processes and threads race, so some programs have several results even with the original. A program that differs is
repeated with both, and the gate prints how often each result came. It fails if ours has one that the original never
has, or one clearly more often.

There is no network, so nothing is verified for real.
"""
import argparse
import collections
import json
import math
import os
import random
import re
import subprocess
import sys
import threading
from pathlib import Path

from refenv import CACHE
from refenv import REF
from refenv import ROOT

import fuzz_make
from fuzz_make import FILTERS
from fuzz_make import Maker
from fuzz_make import Material

SAMPLES = ROOT / 'tools/python_samples'
HEURISTICS = (
    'is_sequential_string', 'is_potential_uuid', 'is_likely_id_string', 'is_non_text_file', 'is_templated_secret',
    'is_prefixed_with_dollar_sign', 'is_indirect_reference', 'is_lock_file', 'is_not_alphanumeric_string',
    'is_swagger_file',
)
CORE = 'detect_secrets.core.'
BATCH = 40


class Program(Maker):
    """One program. `self.lines` is its text."""

    def __init__(self, rng: random.Random, material: Material) -> None:
        super().__init__(rng, material, 'extras')
        self.lines = []
        self.pad = ''
        self.collections = 0
        # Some custom code remembers what it saw. Then the order must be the same each time.
        self.stateful = self.maybe(.1)
        self.links = {}

    def make(self) -> dict:
        rng = self.rng
        self.folders = ['.', *rng.sample(('sub', 'sub/deep', 'tests', 'with space'), rng.choice((0, 0, 1, 2)))]
        files = {}
        for _ in range(rng.choice((1, 2, 3, 5))):
            _, name, text = self.file()
            # Upstream needs a second for a hundred long lines.
            files[name] = text[:rng.choice((1000, 3000, 8000))]
        files['plugin.py'], files['filter.py'] = fuzz_make.OWN_PLUGIN, fuzz_make.OWN_FILTER
        files['words.txt'] = '\n'.join(s for s in self.used[:20] if self.maybe(.5)) + '\nhunter\n'
        if self.maybe(.1):
            self.links['link.py'] = rng.choice((self.paths[0], 'missing', '.'))
            self.paths.append('link.py')
        self.block(0, rng.choice((1, 2, 4, 8)))
        return {'files': files, 'links': self.links, 'program': '\n'.join(self.lines) + '\n'}

    def say(self, line: str) -> None:
        self.lines.append(self.pad + line)

    def show(self, what: str) -> None:
        parallel = any(name in what for name in ('scan_files', 'in_threads', 'in_processes', 'baseline.create'))
        self.say(f'show(lambda: {what}, True)' if parallel else f'show(lambda: {what})')

    # Arguments

    def path(self) -> str:
        """An expression for a file name."""
        rng = self.rng
        path = rng.choice(self.paths)
        kind = rng.random()
        if kind < .75:
            return repr(path)
        return rng.choice((
            repr('./' + path), f'os.path.abspath({path!r})', repr(path.replace('/', '//')), repr('sub/../' + path), "'missing.py'",
            "'.'", "''", "'plugin.py'", "'nul\\0.py'", "'\\udcff.py'", f'type("Name", (str,), {{}})({path!r})', repr('/dev/null'),
            f'{path!r}.encode()', "__import__('pathlib').Path('plugin.py')", 'None',
        ))

    def text(self) -> str:
        rng = self.rng
        kind = rng.randrange(12)
        if kind < 8:
            return '\n'.join(self.line(rng.choice(('.py', '.js', '.yaml'))))
        if kind == 8:
            return self.secret()
        if kind == 9:
            return rng.choice(('', ' ', '\n', '\udcff', '\u019b' * 30, 'password = "\u1c89\u0660abc12"', "x = '" + '1' * 5000 + "'", 'é' * 40))
        if kind == 10:
            return self.secret() + ' ' + self.secret()
        return self.content('x.txt')[:2000]

    def diff(self) -> str:
        out = []
        for _ in range(self.rng.choice((1, 1, 2, 3))):
            name = self.rng.choice(self.paths)
            lines = [part for _ in range(self.rng.randrange(1, 6)) for line in self.line('.py') for part in line.split('\n')]
            start = self.rng.randrange(1, 50)
            marks = self.rng.choices('+++ ', k=len(lines))
            out += [
                f'diff --git a/{name} b/{name}', f'--- a/{name}', f'+++ b/{name}',
                f'@@ -{start},{marks.count(" ")} +{start},{len(lines)} @@', *(mark + line for mark, line in zip(marks, lines)),
            ]
        if self.maybe(.05):
            out.append(self.rng.choice(('nonsense', '@@ -1 +1 @@', '--- x')))
        return '\n'.join(out) + self.rng.choice(('\n', ''))

    def plugins_used(self) -> list:
        rng = self.rng
        names = sorted(self.material.plugins)
        out = []
        for name in rng.sample(names, rng.choice((1, 2, 5, 12, len(names)))):
            entry = {'name': name}
            if name.endswith('HighEntropyString') and self.maybe(.6):
                entry['limit'] = rng.choice((0, 1, 2.5, 3, 3.0, 4.5, 8, 7.99))
            if name == 'KeywordDetector' and self.maybe(.3):
                entry['keyword_exclude'] = rng.choice((self.pattern(), '', 'pass', '(?i)TOKEN'))
            out.append(entry)
        if self.maybe(.15):
            for file, name in rng.sample((
                ('simple', 'HippoDetector'), ('verified', 'Verified'), ('verified', 'NeedsContext'),
                *((('lines', 'Counter'), ('lines', 'Lazy')) if self.stateful else ()),
            ), rng.choice((1, 1, 2))):
                out.insert(rng.randrange(len(out) + 1), {'name': name, 'path': f'file://{{samples}}/{file}.py'})
        if self.maybe(.05):
            out.append({'name': 'HippoDetector', 'path': 'file://plugin.py'})
        if self.maybe(.02):
            out.append(rng.choice(({'name': 'Nope'}, {'name': 'AWSKeyDetector', 'limit': 3}, {}, {'name': 'HexHighEntropyString', 'limit': 9})))
        return out

    def filters_used(self) -> list:
        rng = self.rng
        out = [{'path': f'{FILTERS}heuristic.{name}'} for name in rng.sample(HEURISTICS, rng.choice((0, 2, 5, len(HEURISTICS))))]
        if self.maybe(.8):
            out.append({'path': FILTERS + 'allowlist.is_line_allowlisted'})
        for what in ('file', 'line', 'secret'):
            if self.maybe(.15):
                patterns = [self.pattern() for _ in range(rng.choice((1, 1, 2, 3)))]
                out.append({'path': f'{FILTERS}regex.should_exclude_{what}', 'pattern': patterns})
        if self.maybe(.2):
            out.append({'path': FILTERS + 'common.is_ignored_due_to_verification_policies', 'min_level': rng.choice((0, 2, 2, 3))})
        if self.maybe(.1):
            out.append({'path': FILTERS + 'common.is_baseline_file', 'filename': rng.choice((*self.paths, 'x'))})
        if self.maybe(.12):
            out.append({'path': FILTERS + 'wordlist.should_exclude_secret', 'min_length': rng.choice((3, 0, 5)), 'file_name': 'words.txt', 'file_hash': 'x'})
        if self.maybe(.12):
            out.append({'path': FILTERS + 'gibberish.should_exclude_secret', 'limit': rng.choice((3.7, 0, 2, 4.0, 10))})
        if self.maybe(.12):
            name = rng.choice(fuzz_make.FILTER_NAMES if self.maybe(.9) else fuzz_make.ODD_FILTERS)
            if name == 'stateful' and not self.stateful:
                name = 'by_all'
            out.append({'path': rng.choice((f'file://{{samples}}/acme_filters.py::{name}', f'acme_filters.{name}', 'file://filter.py::drop'))})
        if self.maybe(.03):
            out.append({'path': rng.choice(('nothing.here', 'file://nope.py::x', 'os.path.exists', FILTERS + 'heuristic.nope', 'http://a.b/c'))})
        rng.shuffle(out)
        return out

    def config(self) -> str:
        """An expression for settings."""
        config = {}
        if self.maybe(.95):
            config['plugins_used'] = self.plugins_used()
        if self.maybe(.6):
            config['filters_used'] = self.filters_used()
        return repr(config).replace('{samples}', "' + SAMPLES + '")

    # Statements

    def block(self, depth: int, count: int) -> None:
        for _ in range(count):
            if depth < 3 and self.maybe(.35 if depth else .8):
                self.within(depth)
            else:
                self.statement()

    def within(self, depth: int) -> None:
        rng = self.rng
        self.say('try:')
        outer = self.pad
        self.pad += '    '
        if self.maybe(.93):
            with_what = rng.choice(('default_settings()', f'transient_settings({self.config()})', f'transient_settings({self.config()})'))
        else:
            with_what = self.mock()
        self.say(f'with {with_what}:')
        self.pad += '    '
        self.block(depth + 1, rng.choice((1, 2, 3, 5)))
        if self.maybe(.05):
            self.say("raise KeyError('mine')")
        self.pad = outer
        self.say('except Exception as error:')
        self.say('    caught = error')
        self.say('    show(lambda: caught)')

    def mock(self) -> str:
        """Something of `detect_secrets` or of Python is replaced for a while.

        Not `os.path.basename`: upstream loads its transformers with it on the first scan, which the library puts
        off. If that then happens under such a mock, upstream finds none.
        """
        path = self.path()
        return self.rng.choice((
            f"mock.patch('{CORE}scan.open', mock.mock_open(read_data={self.text()!r}))",
            f"mock.patch('builtins.open', mock.mock_open(read_data={self.text()!r}))",
            "mock.patch('detect_secrets.filters.heuristic.is_sequential_string', return_value=True)",
            "mock.patch.object(filters.heuristic, 'is_swagger_file', lambda filename: True)",
            "mock.patch.object(plugins.keyword.KeywordDetector, 'analyze_string', lambda self, string, **more: ['mine'])",
            "mock.patch.object(plugins.aws.AWSKeyDetector, 'denylist', [__import__('re').compile('pass')])",
            "mock.patch.object(plugins.aws.AWSKeyDetector, 'secret_type', 'Mine')",
            "mock.patch.object(plugins.high_entropy_strings.HighEntropyStringsPlugin, 'calculate_shannon_entropy', lambda self, data: 5)",
            "mock.patch.object(plugins.slack.SlackDetector, 'verify', lambda self, secret: detect_secrets.constants.VerifiedResult.VERIFIED_TRUE)",
            f"mock.patch('{CORE}scan._scan_line', return_value=[])",
            f"mock.patch('{CORE}scan.get_plugins', return_value=[])",
            f"mock.patch('{CORE}scan.get_transformed_file', return_value=None)",
            f"mock.patch('{CORE}scan.scan_file', return_value=[])",
            f"mock.patch('{CORE}scan.PotentialSecret', side_effect=ValueError('mine'))",
            f"mock.patch.object(PotentialSecret, '__eq__', lambda a, b: False)",
            "mock.patch('os.path.isfile', return_value=True)",
            f"mock.patch('os.path.isfile', side_effect=lambda path: path != {path})",
            "mock.patch.dict(detect_secrets.plugins.keyword.QUOTES_REQUIRED_DENYLIST_REGEX_TO_GROUP, clear=True)",
            "mock.patch('detect_secrets.filters.allowlist._get_file_to_index_dict', return_value=[])",
            "mock.patch('requests.get', side_effect=requests.exceptions.ConnectionError)",
            "mock.patch.object(log, 'info')",
            "mock.patch('detect_secrets.unrelated', create=True)",
            "mock.patch('detect_secrets.core.scan.len', lambda x: 0, create=True)",
        ))

    def statement(self) -> None:
        rng = self.rng
        kind = rng.randrange(100)
        if kind < 25:
            self.show(f'scan_file({self.path()})')
        elif kind < 40:
            self.show(f'scan_line({self.text()!r})' if self.maybe(.95) else f"scan_line({rng.choice(('None', '5', 'b' + repr('x'), '[]'))})")
        elif kind < 47:
            self.show(f'scan_for_allowlisted_secrets_in_file({self.path()})')
        elif kind < 53:
            self.show(f"{rng.choice(('scan_diff', 'scan_diff', 'scan_for_allowlisted_secrets_in_diff'))}({self.diff()!r})")
        elif kind < 70:
            self.collection()
        elif kind < 76:
            self.steps()
        elif kind < 86:
            self.change_settings()
        elif kind < 89:
            self.say(f"log.setLevel({rng.choice(('10', '20', '30', '30', '30', '40', '40', '40', '40', '0'))})")
        elif kind < 93 and self.stateful:
            self.show('state()')
        elif kind < 92:
            files = [self.path() for _ in range(rng.randrange(2, 7))]
            self.show(f"in_threads([{', '.join(f'lambda: scan_file({f})' for f in files)}])")
        elif kind < 93:
            files = [repr(rng.choice(self.paths)) for _ in range(3)]
            self.show(f"in_processes({rng.choice(('fork', 'fork', 'spawn'))!r}, {self.config()}, [{', '.join(files)}])")
        elif kind < 96:
            self.program()
        elif kind < 98:
            path = rng.choice(self.paths)
            self.say(f'show(lambda: written({path!r}, {self.content(path)[:3000]!r}))')
        elif kind < 99 and self.maybe(.3):
            self.say("__import__('yaml').SafeLoader.add_constructor('!custom', lambda loader, node: 'x')")
        elif kind < 99:
            self.say(f"show(lambda: os.chdir({rng.choice(self.folders)!r}))")
        else:
            self.show('state()')

    def steps(self) -> None:
        """A generator that isn't finished in one go."""
        self.say(f"found = {self.rng.choice(('scan_file', 'scan_file', 'scan_for_allowlisted_secrets_in_file'))}({self.path()})")
        self.say('taken = []')
        for _ in range(self.rng.randrange(1, 4)):
            self.show('step(found, taken)')
            if self.maybe(.4):
                self.show(self.rng.choice((f'scan_line({self.text()!r})', f'scan_file({self.path()})')))
        if self.maybe(.7):
            self.show("(item for part in (taken, found) for item in part)")
        else:
            self.say('found.close()')

    def change_settings(self) -> None:
        rng = self.rng
        name = rng.choice(sorted(self.material.plugins))
        path = rng.choice((f'{FILTERS}heuristic.{rng.choice(HEURISTICS)}', FILTERS + 'allowlist.is_line_allowlisted', FILTERS + 'common.is_invalid_file'))
        self.show(rng.choice((
            f'get_settings().disable_filters({path!r})', f'get_settings().disable_plugins({name!r})',
            f"get_settings().configure_filters({self.config()}.get('filters_used', []))",
            f"get_settings().configure_plugins({self.config()}.get('plugins_used', []))",
            f'configure_settings_from_baseline({self.config()}) and None', f'configure_settings_from_baseline({self.config()}, filename={self.paths[0]!r}) and None',
            'cache_bust()', 'get_settings().clear()', 'get_filters.cache_clear()', 'get_plugins.cache_clear()', 'get_settings.cache_clear()',
            f'get_settings().filters.pop({path!r}, None)', f'get_settings().filters.update({{{path!r}: {{}}}})',
            'get_plugins().reverse()', 'get_filters().reverse()', 'get_plugins().pop()', 'get_filters().pop()',
            "[setattr(p, 'entropy_limit', 2) for p in get_plugins() if hasattr(p, 'entropy_limit')]",
            "[setattr(p, 'keyword_exclude', __import__('re').compile('a')) for p in get_plugins() if hasattr(p, 'keyword_exclude')]",
            "[setattr(p, 'mine', 1) for p in get_plugins()[:1]]",
            'filters.regex._get_line_exclusion_regex.cache_clear()', 'get_settings().json()',
            "filters.gibberish.initialize(limit=3.0)", "filters.wordlist.initialize('words.txt', min_length=4) and None",
        )))

    def collection(self) -> None:
        """A `SecretsCollection` and what one does with it."""
        rng = self.rng
        self.collections += 1
        name = f'c{self.collections}'
        kind = rng.choice(('SecretsCollection', 'SecretsCollection', 'SecretsCollection', 'Quiet'))
        root = rng.choice(('', '', '', repr(rng.choice(self.folders)), 'os.getcwd()'))
        self.say(f'{name} = {kind}({root})')
        for _ in range(rng.choice((1, 1, 2))):
            how = rng.randrange(10)
            if how < 5:
                files = [self.path() for _ in range(rng.choice((0, 1, 2, 3, 6)))]
                # Two names of one file race to be the one that is kept.
                files = ', '.join(dict.fromkeys(f for f in files if 'abspath' not in f and './' not in f and '//' not in f))
                more = 'num_processors=1' if self.stateful else 'num_processors=2' if self.maybe(.9) else f"num_processors={rng.choice(('1', 'True', '2.0', '-1', '0'))}"
                self.show(f'{name}.scan_files({files}{", " if files else ""}{more})')
            elif how < 9:
                self.show(f'{name}.scan_file({self.path()})')
            else:
                self.show(f'{name}.scan_diff({self.diff()!r})')
        self.show(name)
        other = f'c{rng.randrange(1, self.collections + 1)}'
        for _ in range(rng.choice((0, 0, 1, 2))):
            self.show(rng.choice((
                f'{name} == {other}', f'{name} - {other}', f'{name}.merge({other})', f'{name}.trim({other})', f'{name}.trim()',
                f'list({name})', f'{name}.json()', f'len({name})', f'bool({name})', f'{name}.exactly_equals({name})',
                f"{{k: v for k, v in baseline.format_for_output({name}).items() if k != 'generated_at'}}",
                f'baseline.load(baseline.format_for_output({name}))', f"baseline.save_to_file({name}, 'b.json')",
                "baseline.load(baseline.load_from_file('b.json'), 'b.json')",
                f"baseline.create({', '.join(repr(f) for f in self.folders[-1:])}, should_scan_all_files=True, num_processors={1 if self.stateful else 2})",
            )))

    def program(self) -> None:
        """The commands, called from Python."""
        path = self.rng.choice(self.paths)
        self.show(self.rng.choice((
            f"[detect_secrets.main.main(['scan', {path!r}]), None][1]",
            f"detect_secrets.main.main(['scan', '--string', {self.secret()!r}])",
            f"detect_secrets.main.main(['scan', '--only-allowlisted', {path!r}])",
            f"detect_secrets.pre_commit_hook.main([{path!r}])", f"detect_secrets.pre_commit_hook.main([{path!r}, 'plugin.py'])",
        )))


CACHES = (
    'cache_bust()', 'get_filters.cache_clear()', 'get_plugins.cache_clear()', 'get_settings.cache_clear()',
    'filters.regex._get_file_exclusion_regex.cache_clear()', 'filters.regex._get_line_exclusion_regex.cache_clear()',
    'filters.regex._get_secret_exclusion_regex.cache_clear()', 'filters.common._get_baseline_filename.cache_clear()',
    'filters.wordlist.get_automaton.cache_clear()', 'filters.gibberish.get_model.cache_clear()',
    'get_mapping_from_secret_type_to_class.cache_clear()', 'get_filters() and None', 'get_plugins() and None',
)


class SettingsProgram(Program):
    """Changes the settings in every way there is, and looks at what each scan then finds."""

    def make(self) -> dict:
        case = super().make()
        # So that a scan that misses something shows, whatever the random files hold.
        lines = [self.secret() for _ in range(3)] + ["password = 'hunter2xQz9'", f"key = '{self.secret()}'"]
        for name in self.known:
            lines = self.rng.sample(lines, len(lines))
            case['files'][name] = '\n'.join(part for x in lines for part in (*self.line(name[-3:]), x)) + '\n'
        # Last, so that the rest of each program is the same as before there were these.
        if self.maybe(.04):
            self.lines, self.pad = [], ''
            self.fail_in_processes()
            case['program'] += '\n'.join(self.lines) + '\n'
        return case

    def fail_in_processes(self) -> None:
        """Scans several files with settings that raise an error in the processes that upstream starts."""
        rng = self.rng
        plugins = [{'name': 'KeywordDetector'}, {'name': rng.choice(sorted(self.material.plugins))}]
        if self.maybe(.6):
            file, name = rng.choice((('simple', 'HippoDetector'), ('lines', 'Lazy'), ('lines', 'Lazy')))
            plugins.append({'name': name, 'path': f'file://{{samples}}/{file}.py'})
        files = rng.sample(self.known, rng.choice((2, 3, 4)))
        most = rng.choice((1, 1, 2))
        wanted, change = [{'path': FILTERS + 'heuristic.is_sequential_string'}], None
        kind = rng.randrange(10)
        if kind < 6:
            broken = {'pattern': [rng.choice(('(', '[a', 'a{99999999999999999999}', '(' * 3000 + ')' * 3000, 5))]}
            regex = f"{FILTERS}regex.should_exclude_{rng.choice(('file', 'line', 'secret'))}"
            wanted.append({'path': regex, **(broken if self.maybe(.9) else {})})
        elif kind < 8:
            # Refused only by the processes, as this one has its plugins already.
            change = "get_settings().plugins.update({'KeywordDetector': {'nothing': 1}})"
        else:
            wanted.append({'path': 'file://{samples}/acme_filters.py::value_error'})
            self.say('with open("raises.py", "w") as file:')
            self.say("    file.write('x = 1\\npassword = \"myKey7xQz\"\\n')")
            files.insert(rng.randrange(3), 'raises.py')
            # Which files are done before a plugin or filter raises an error depends on how long each takes, so with
            # several processes the odds aren't the original's. See docs/PARITY.md.
            most = 1
            plugins = [entry for entry in plugins if entry['name'] != 'Lazy']
            if len(plugins) > 2:
                # It notes which lines it sees, and how many of the next file it still gets is chance as well.
                files.remove('raises.py')
                files.append('raises.py')
        config = repr({'plugins_used': plugins, 'filters_used': wanted}).replace('{samples}', "' + SAMPLES + '")
        names = ', '.join(map(repr, files))
        self.say('try:')
        self.say(f'    with transient_settings({config}):')
        self.pad = ' ' * 8
        if change:
            self.show('len(get_plugins())')
            self.show(change)
        self.say('failing = SecretsCollection()')
        self.show(f'failing.scan_files({names}, num_processors={most})')
        self.show('failing')
        self.pad = ''
        self.say('except Exception as error:')
        self.say('    caught = error')
        self.say('    show(lambda: caught)')

    def block(self, depth: int, count: int) -> None:
        if not depth:
            self.known = ['known.py', 'known.yaml', 'sub/known.txt', 'known.ini']
            self.paths += self.known
        super().block(depth, count)

    def mock(self) -> str:
        return 'default_settings()' if self.maybe(.8) else super().mock()

    def statement(self) -> None:
        kind = self.rng.randrange(100)
        if kind < 45:
            for _ in range(self.rng.choice((1, 1, 2, 3))):
                self.change_settings()
            self.look()
        elif kind < 60:
            self.look()
        elif kind < 85:
            self.steps()
        elif kind < 90:
            self.show('state()')
        else:
            super().statement()

    def look(self) -> None:
        """A scan of something with secrets in it."""
        rng = self.rng
        name, other = rng.sample(self.known, 2)
        kind = rng.randrange(12)
        if kind < 4:
            self.show(f'scan_file({name!r})')
        elif kind < 6:
            self.show(f'scan_line({self.secret() + " password = " + repr(self.secret())!r})')
        elif kind < 7:
            self.show(f'scan_for_allowlisted_secrets_in_file({name!r})')
        elif kind < 8:
            self.show(f'scan_diff({self.diff()!r})')
        elif kind < 11:
            self.collections += 1
            c = f'c{self.collections}'
            self.say(f'{c} = SecretsCollection()')
            # Two processes, or as many as there are.
            self.show(f'{c}.scan_files({name!r}, {other!r}, num_processors={1 if self.stateful else 2})')
            self.show(c)
        elif self.stateful:
            # What counts its calls would depend on which thread is first.
            self.look()
        else:
            self.show(f"in_threads([lambda: scan_file({name!r}), lambda: scan_file({other!r}), lambda: scan_file({name!r})])")

    def steps(self) -> None:
        rng = self.rng
        kind = rng.randrange(10)
        what = (
            f'scan_file({rng.choice(self.known)!r})' if kind < 5
            else f'scan_for_allowlisted_secrets_in_file({rng.choice(self.known)!r})' if kind < 6
            else f'scan_line({(self.secret() + " " + self.secret())!r})' if kind < 8 else f'scan_diff({self.diff()!r})'
        )
        self.say(f'found = {what}')
        self.say('taken = []')
        for _ in range(rng.randrange(1, 4)):
            for _ in range(rng.choice((0, 1, 1, 2, 4))):
                self.show('step(found, taken)')
            for _ in range(rng.choice((1, 1, 2))):
                self.change_settings()
            if self.maybe(.2):
                self.look()
        self.show('(item for part in (taken, found) for item in part)')
        if self.maybe(.5):
            self.look()

    def change_settings(self) -> None:
        rng = self.rng
        kind = rng.randrange(10)
        if kind < 3:
            super().change_settings()
        elif kind < 5:
            self.show(rng.choice(CACHES))
        elif kind < 6:
            # Without the caches, or with them.
            self.show(f'get_settings().{rng.choice(("disable_plugins", "disable_filters"))}() and None')
        else:
            self.show(self.edit())

    def edit(self) -> str:
        """Changes a list or dictionary, or an object in one, in place."""
        rng = self.rng
        name = rng.choice(sorted(self.material.plugins))
        limit = rng.choice((0, 1, 2.5, 3.0, 4.5, 8, 9))
        config = rng.choice((self.plugins_used, self.filters_used))
        path = FILTERS + rng.choice((
            f'heuristic.{rng.choice(HEURISTICS)}', 'allowlist.is_line_allowlisted', 'common.is_invalid_file',
        ))
        what = rng.choice(('file', 'line', 'secret'))
        regex = f'{FILTERS}regex.should_exclude_{what}'
        pattern = self.pattern()
        make = f"plugins_core.initialize.from_plugin_classname({name!r})"
        entries = repr(config()).replace('{samples}', "' + SAMPLES + '")
        return rng.choice((
            f'get_settings().plugins.pop({name!r}, None)', f'get_settings().plugins.update({{{name!r}: {{}}}})',
            'get_settings().plugins.clear()', 'get_settings().filters.clear()',
            f"get_settings().plugins.update({{'Base64HighEntropyString': {{'limit': {limit}}}}})",
            f"get_settings().plugins.get('HexHighEntropyString', {{}}).update(limit={limit})",
            f'get_settings().filters.pop({path!r}, None)', f'get_settings().filters.update({{{path!r}: {{}}}})',
            f"get_settings().filters.update({{{regex!r}: {{'pattern': [{pattern!r}]}}}})",
            f"get_settings().filters.get({regex!r}, {{}}).get('pattern', []).append({pattern!r})",
            f"get_settings().filters.get({regex!r}, {{}}).update(pattern=[{pattern!r}])",
            f"get_settings().filters.get('{FILTERS}gibberish.should_exclude_secret', {{}}).update(limit={limit})",
            f"get_settings().filters.update({{'{FILTERS}common.is_ignored_due_to_verification_policies': {{'min_level': 2}}}})",
            f"get_settings().filters.pop('{FILTERS}common.is_ignored_due_to_verification_policies', None)",
            f'get_plugins().append({make})', f'get_plugins().insert(0, {make})', f'get_plugins().__setitem__(slice(None), [{make}])',
            'get_plugins().pop()', 'get_plugins().pop(0)', 'get_plugins().clear()', 'get_plugins().reverse()',
            'get_filters().pop()', 'get_filters().pop(0)', 'get_filters().clear()', 'get_filters().reverse()',
            'get_filters().append(filters.heuristic.is_sequential_string)',
            'get_filters().insert(0, filters.heuristic.is_potential_uuid)',
            f"[setattr(p, 'entropy_limit', {limit}) for p in get_plugins() if hasattr(p, 'entropy_limit')]",
            "[setattr(p, 'charset', 'abc') for p in get_plugins() if hasattr(p, 'charset')]",
            f"[setattr(p, 'keyword_exclude', {rng.choice(('None', '__import__(chr(114) + chr(101)).compile(chr(112))'))}) for p in get_plugins() if hasattr(p, 'keyword_exclude')]",
            f"[setattr(p, 'denylist', [__import__('re').compile('pass')]) for p in get_plugins()[{rng.randrange(5)}:{rng.randrange(5, 9)}]]",
            "[setattr(p, 'secret_type', 'Mine') for p in get_plugins()[:2]]",
            f'get_settings().configure_plugins({entries if entries.startswith("[{") and "path" not in entries else "[]"}) and None',
            f'get_settings().set({self.config()}) and None', f'configure_settings_from_baseline({self.config()}) and None',
            f'transient_settings({self.config()}).__enter__() and None',
            f"get_settings().disable_plugins({name!r}) and None", f'get_settings().disable_filters({path!r}) and None',
            f'filters.gibberish.initialize(limit={limit})', f"filters.wordlist.initialize('words.txt', min_length={rng.choice((0, 4))}) and None",
            f"filters.wordlist.get_automaton().add_word({self.secret().lower()!r}, 1)", "filters.wordlist.get_automaton().make_automaton()",
            "filters.wordlist.get_automaton().clear()", "filters.gibberish.get_model().train('hunter two password')",
            "setattr(filters.gibberish.get_model(), 'charset', '')",
        ))


# Running them

# A program that differs is run this often again with both, and up to the second number to see a rare result.
REPEATS = 30
MOST_REPEATS = 1000
RARE = .001

ENVIRONMENTS = (
    {}, {}, {}, {'LC_ALL': 'C'}, {'LC_ALL': 'C', 'PYTHONUTF8': '0', 'PYTHONCOERCECLOCALE': '0'},
    {'PYTHONWARNINGS': 'error::DeprecationWarning:__main__'},
)


def command(python: list, folder: str, env: dict) -> list:
    if '{env}' in python:
        at = python.index('{env}')
        flags = [part for name, value in env.items() for part in ('-e', f'{name}={value}')]
        return [*python[:at], *flags, *python[at + 1:], '/tools/api_run.py', '/tools/python_samples', folder]
    # Port 1: nothing listens there, and nothing else can be reached.
    return [sys.executable, str(ROOT / 'tools/verify_jail.py'), '1', *python, str(ROOT / 'tools/api_run.py'), str(SAMPLES), folder]


def run(python: list, cases: list, number: int, part: str = '') -> list:
    """The results of `cases`, of which the first has this number."""
    folder = f'/tmp/api-gate-{os.getpid()}-{number}{part}'
    env = {**ENVIRONMENTS[number // BATCH % len(ENVIRONMENTS)], 'PYTHONHASHSEED': str(number // BATCH)}
    text = ''.join(json.dumps(case) + '\n' for case in cases)
    done = subprocess.run(
        command(python, folder, env), input=text.encode(), capture_output=True,
        env={**{k: v for k, v in os.environ.items() if k in ('PATH', 'LANG')}, 'LANG': 'C.UTF-8', **env},
    )
    lines = done.stdout.decode().splitlines()
    if len(lines) != 2 * len(cases):
        if len(cases) > 1:
            # The others can still be compared.
            return [run(python, [case], number, f'-{index}')[0] for index, case in enumerate(cases)]
        return [(['WORKER', done.stderr.decode()[-3000:]], None)]
    return [(json.loads(lines[i]), json.loads(lines[i + 1])) for i in range(0, len(lines), 2)]


def chance(many: int, tries: int, few: int, other_tries: int) -> float:
    """How likely so uneven a split is if both sides are the same (Fisher's exact test)."""
    total, hits = tries + other_tries, many + few
    return sum(
        math.comb(hits, k) * math.comb(total - hits, tries - k) for k in range(many, min(hits, tries) + 1)
        if tries - k <= total - hits
    ) / math.comb(total, tries)


def first_difference(a, b, where: str = ''):
    if type(a) is type(b) is list:
        for index, (x, y) in enumerate(zip(a, b)):
            if x != y:
                return first_difference(x, y, f'{where}[{index}]')
        return where, a[len(b):], b[len(a):]
    if type(a) is type(b) is dict:
        return where, {k: v for k, v in a.items() if b.get(k) != v}, {k: v for k, v in b.items() if a.get(k) != v}
    if isinstance(a, str) and isinstance(b, str) and '\n' in a:
        a, b = a.splitlines(), b.splitlines()
        return where, [x for x in a if x not in b], [x for x in b if x not in a]
    return where, a, b


def build_image(base: str, wheel: Path) -> tuple:
    """An image with both packages for the Python of `base`."""
    name = 'bloody-secrets-gate:' + base.replace(':', '-').replace('/', '-')
    install = 'apt-get update -qq && apt-get install -qq -y git build-essential' if 'alpine' not in base else 'apk add -q git build-base'
    folder = CACHE / 'image'
    folder.mkdir(parents=True, exist_ok=True)
    (folder / wheel.name).write_bytes(wheel.read_bytes())
    packed = subprocess.run(['git', '-C', str(REF), 'archive', 'HEAD'], check=True, capture_output=True).stdout
    (folder / 'original.tar').write_bytes(packed)
    more = 'unidiff==0.7.5 pyahocorasick gibberish-detector'
    (folder / 'Dockerfile').write_text(f'''\
FROM {base}
RUN {install}
ADD original.tar /original
COPY {wheel.name} /
RUN python -m venv /theirs && /theirs/bin/pip install -q /original {more}
RUN python -m venv /ours && /ours/bin/pip install -q /{wheel.name} {more}
''')
    subprocess.run(['docker', 'build', '-q', '-t', name, str(folder)], check=True, stdout=subprocess.DEVNULL)
    start = ['docker', 'run', '--rm', '-i', '--init', '--network', 'none', '-v', f'{ROOT}/tools:/tools:ro', '{env}', name]
    return [*start, '/theirs/bin/python'], [*start, '/ours/bin/python']


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--ours', help='the Python that has bloody-secrets')
    parser.add_argument('--image')
    parser.add_argument('--wheel', type=Path)
    parser.add_argument('--cases', type=int, default=2000)
    parser.add_argument('--seed', type=int, default=0)
    parser.add_argument('--jobs', type=int, default=8)
    parser.add_argument('--only', type=int, help='show this case in full')
    parser.add_argument('--repeat', type=int, metavar='NUMBER', help='run this case often, even if both agree at first')
    parser.add_argument('--times', type=int, help='how often `--repeat` runs it with each')
    parser.add_argument('--keep-going', action='store_true')
    parser.add_argument('--settings', action='store_true')
    args = parser.parse_args()
    material = Material(REF, CACHE / 'corpus/django', CACHE / 'fuzz')
    theirs, ours = build_image(args.image, args.wheel) if args.image else ([sys.executable], [args.ours])

    def make(number: int) -> dict:
        return (SettingsProgram if args.settings else Program)(random.Random(number), material).make()

    if args.only is not None:
        case = make(args.only)
        for line in enumerate(case['program'].splitlines(), 1):
            print('%4d %s' % line)
        (a, _), (b, counts) = run(theirs, [case], args.only)[0], run(ours, [case], args.only)[0]
        print(ENVIRONMENTS[args.only // BATCH % len(ENVIRONMENTS)], counts)
        if a == b:
            print('same')
        elif isinstance(a[0], list) and isinstance(b[0], list):
            at = next((x[-1] for x, y in zip(a[0], b[0]) if x != y), 'the end')
            print(f'DIFFERENT at line {at}: {first_difference(a, b)}')
        else:
            print(f'DIFFERENT {a}\n{b}')
        return a != b

    def repeat(case: dict, a: list, b: list, number: int) -> tuple:
        """Whether both do the same if they run often, and a line that says what they did. Processes and threads race,
        so the original can have several results. Ours may have only those, and none clearly more often."""
        names, counts = {}, (collections.Counter(), collections.Counter())

        def note(side: int, result: list) -> str:
            text = 'never ends' if result[0] == 'DIED' else json.dumps(result)
            name = names.setdefault(text, 'never ends' if text == 'never ends' else chr(ord('A') + len(names)))
            counts[side][name] += 1
            return name

        first = note(0, a), note(1, b)
        for side in counts:
            # They were picked because they differ, so they say nothing about how often that is.
            side.clear()
        for times in range(1, MOST_REPEATS + 1):
            for side, python in enumerate((theirs, ours)):
                note(side, run(python, [case], number)[0][0])
            # The jobs of this gate can make a program late.
            unknown = {first[1], *counts[1]} - {first[0], *counts[0]} - {'never ends'}
            if times >= (args.times or REPEATS) and not unknown:
                break
        unknown |= {'never ends'} & counts[1].keys() - {first[0], *counts[0]}
        often = [
            name for name in counts[1]
            if chance(counts[1][name], times, counts[0][name], times) < RARE
        ]
        both = '; '.join(
            f'{who} first {name}, then ' + ', '.join(f'{n}: {k}' for n, k in sorted(side.items()))
            for who, name, side in zip(('original', 'ours'), first, counts)
        )
        why = f'  ONLY OURS: {sorted(unknown)}' if unknown else f'  MORE OFTEN WITH OURS: {often}' if often else ''
        return not why, f'{number}: {both}{why}'

    if args.repeat is not None:
        case = make(args.repeat)
        fine, line = repeat(case, *(run(python, [case], args.repeat)[0][0] for python in (theirs, ours)), args.repeat)
        print(line)
        return not fine

    lock, wrong, useless, unsteady, done = threading.Lock(), [], [], [], 0
    dead = collections.Counter()
    totals, reasons = collections.Counter(), collections.Counter()
    batches = iter(range(args.seed, args.seed + args.cases, BATCH))

    def work() -> None:
        nonlocal done
        while args.keep_going or len(wrong) < 10:
            with lock:
                start = next(batches, None)
                if start is None:
                    return
                # Making programs isn't safe in several threads.
                cases = [make(number) for number in range(start, start + BATCH)]
            results = [*zip(run(theirs, cases, start), run(ours, cases, start))]
            for index, ((a, _), (b, _)) in enumerate(results):
                if a != b:
                    fine, line = repeat(cases[index], a, b, start + index)
                    if fine:
                        results[index] = (a, None), (a, None)
                    with lock:
                        # Upstream's `Pool` sometimes waits forever for a process that has failed.
                        dead.update(who for who, x in (('original', a), ('ours', b)) if x[0] == 'DIED')
                        unsteady.append(line)
            with lock:
                for number, ((a, _), (b, counts)) in enumerate(results, start):
                    done += 1
                    for name in ('native', 'mixed', 'python'):
                        totals[name] += (counts or {}).get(name, 0)
                    reasons.update((counts or {}).get('reasons', {}))
                    if a[0] in ('DIED', 'WORKER') and a == b:
                        useless.append(number)
                    elif a != b:
                        wrong.append(number)
                        where, x, y = first_difference(a, b)
                        print(f'WRONG {number}: at {where}\n  original {str(x)[:700]}\n  ours     {str(y)[:700]}', flush=True)
                if sys.stderr.isatty():
                    print(f'\r{done}', end='', file=sys.stderr)

    threads = [threading.Thread(target=work) for _ in range(args.jobs)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    if useless:
        print(f'told nothing, as they failed with both: {useless}')
    if unsteady:
        print(f'{len(unsteady)} programs were repeated. Each letter is a result, with how often it came:')
        print(*(f'  {line}' for line in sorted(unsteady)), sep='\n')
        print(f'  never ended the first time: original {dead["original"]}, ours {dead["ours"]}')
    print(f'{done} programs, {len(wrong)} wrong; calls: {dict(totals)}; to Python because of: {dict(reasons)}')
    return 1 if wrong or not totals['native'] else 0


if __name__ == '__main__':
    sys.exit(main())
