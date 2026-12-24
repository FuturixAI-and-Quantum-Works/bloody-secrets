"""Scans with custom plugins or filters, or with verification. The library finds what upstream's plugins look for,
and upstream's code does the rest.

`_helper.py` is the code that the native commands run for the same purpose, src/python/helper.py. There it asks the
program through pipes, here it asks the library.
"""
import json
import logging
import struct

from . import _live
from . import _native
from . import _scan
from ._helper import Bridge


class Direct(Bridge):
    """One scan of one file."""

    def __init__(self, session, entries: tuple, own: set, allowlisted: bool) -> None:
        super().__init__(None)
        self.session = session
        self.entries = entries
        self.native_filters = own
        self.allowlisted = allowlisted
        self.scan = _scan.module('core.scan')
        self.settings = _scan.module('settings')
        self.filters = _scan.module('filters')
        _scan.module('filters.common')
        self.base = _scan.module('plugins.base').BasePlugin
        self.original_lines = self.scan._process_line_based_plugins
        self.channel = self
        self.natives = {id(p) for p, entry in zip(self.settings.get_plugins(), entries) if entry}

    def ask(self, ask: str, **question):
        """What the program answers to the same question."""
        text = json.dumps(question).encode() if ask == 'lines' else b''
        answer = self.session.ask(self.session.library.bloody_look, text, len(text))
        size, = struct.unpack_from('<I', answer)
        reply = json.loads(answer[4:4 + size])
        if reply['kind'] == 'stop':
            # Upstream's code runs into the same trouble by itself.
            raise _native.Refused
        return reply, answer[4 + size:]

    def is_native(self, plugin) -> bool:
        return id(plugin) in self.natives

    def verifies(self, plugin) -> bool:
        # Upstream's `verify` does it, with `requests`.
        return self.is_native(plugin) and type(plugin).verify is not self.base.verify

    def connect_plugins(self) -> None:
        pass

    def begin(self, lines, content, filename: str, allowlisted: bool) -> None:
        self.live = _live.Live()
        self.rest = _live.Rest(filename, lines, content, allowlisted)
        self.has_changed = self.live.has_changed

    def go_on(self, index: int, position, plugin=None, secrets=(), raw: bool = False):
        if position is None:
            return self.rest.go_through(index + 1)
        plugins = self.scan.get_plugins() if position < 0 else self.live.list
        return self.rest.go_on(index, plugins, position, plugin, secrets, raw)

    def own_filters(self):
        return self.native_filters

    def attempts(self, filename: str):
        """`_get_lines_from_file`."""
        given = 0
        try:
            for lines in self.lines_of(filename):
                given += 1
                yield lines
            return
        except _native.Refused:
            _scan.REASONS['file'] += 1
        # Not above, as errors in upstream's code would then have ours as their context.
        for index, lines in enumerate(self.scan._get_lines_from_file(filename)):
            if index >= given:
                self.answer = None
                yield lines


def scan_file(filename: str, entries: tuple, functions: list, paths: list, allowlisted: bool):
    """Upstream's `scan_file`, or `scan_for_allowlisted_secrets_in_file`, from its second step on."""
    scan = _scan.module('core.scan')
    live = _live.Live()
    if scan._is_filtered_out(required_filter_parameters=['filename'], filename=filename):
        return
    # A custom filter may have changed them.
    changed = live.has_changed(0)
    # File names are done. The library needs to know only filters that look at lines and secrets.
    own = [(f, p) for f, p in zip(functions, paths) if p and 'filename' != ''.join(f.injectable_variables)]
    own = [(f, p) for f, p in own if not (allowlisted and p == _scan.ALLOWLIST)]
    try:
        if changed:
            raise _scan.Unsure('settings')
        filters = [_scan.read_filters([p])[0] for _, p in own]
        if _scan.is_cold(tuple(f for f in filters if f), 'line', 'secret'):
            # They are to read their settings when upstream would call them.
            raise _scan.Unsure('settings')
        own = [(f, entry) for (f, _), entry in zip(own, filters) if entry]
        scanner = _scan.NATIVE.scanner(tuple(e for e in entries if e), tuple(entry for _, entry in own))
        session = scanner.take()
    except (_scan.Unsure, _native.Refused):
        # The settings of a built-in filter are odd. Do without the library's opinion on lines.
        own = []
        try:
            if changed:
                raise _scan.Unsure('settings')
            scanner = _scan.NATIVE.scanner(tuple(e for e in entries if e), ())
            session = scanner.take()
        except (_scan.Unsure, _native.Refused):
            session = None
    bridge = Direct(session, entries if session else (), {f for f, _ in own}, allowlisted)
    attempts = bridge.attempts(filename) if session else scan._get_lines_from_file(filename)
    process = bridge.process_allowlisted if allowlisted else bridge.process_lines
    try:
        has_secret = False
        for lines in attempts:
            for secret in process(list(enumerate(lines, start=1)), filename):
                has_secret = True
                yield secret
            if has_secret or allowlisted:
                break
    except IOError:
        name = 'scan_for_allowlisted_secrets_in_file' if allowlisted else 'scan_file'
        _scan.say(name, logging.WARNING, f'Unable to open file: {filename}')
        return
    finally:
        if session:
            scanner.free.append(session)


def scan_lines(lines: list, filename: str, scanner):
    """`_process_line_based_plugins`, for upstream's own plugins and filters. Skips lines without a candidate."""
    scan = _scan.module('core.scan')
    stripped = [line.rstrip() for _, line in lines]
    try:
        _scan.check_names([filename])
        text = '\n'.join(stripped).encode()
        if text.count(b'\n') != max(len(lines) - 1, 0):
            raise _scan.Unsure('lines')
        name = filename.encode()
        found = scanner.run(scanner.library.bloody_hits, name, len(name), text, len(text))
    except (_scan.Unsure, _native.Refused, UnicodeEncodeError):
        _scan.REASONS['lines'] += 1
        found = None
    if found is None:
        yield from scan._process_line_based_plugins(lines, filename=filename)
        return
    hits = {}
    for index, plugin in json.loads(found):
        hits.setdefault(index, set()).add(plugin)
    # Until the line filter has read its settings, each line goes to it as with upstream.
    pattern = 'detect_secrets.filters.regex.should_exclude_line'
    options = _scan.module('settings').get_settings().filters.get(pattern)
    cold = _scan.is_cold(((pattern, options),), 'line')
    if not hits and not cold:
        return
    live, rest = _live.Live(), _live.rest_of(filename, lines)
    for index in range(len(lines)) if cold else sorted(hits):
        if index not in hits and not (cold and _scan.is_cold(((pattern, options),), 'line')):
            continue
        line_number, line = rest.lines[index]
        context = rest.context(line_number)
        if scan._is_filtered_out(required_filter_parameters=['line'], filename=filename, line=line, context=context):
            continue
        for position in sorted(hits.get(index, ())):
            plugin = live.plugins[position]
            # Upstream's code, which looks at the filters again for each secret.
            for secret in scan._scan_line(
                plugin=plugin, filename=filename, line=line, line_number=line_number, context=context,
            ):
                yield from rest.keep(secret, plugin, line, context)
            if live.has_changed(index):
                yield from rest.go_on(index, live.list, position)
                return
