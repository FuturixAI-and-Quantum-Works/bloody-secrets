"""Notices what changes during a scan, and lets upstream's code finish it.

Upstream's scan functions are generators, and look at the settings again for each line and each secret. The library
has answered for the whole file by then. As long as nothing changes, that is the same.
"""
import copy
from itertools import groupby

from detect_secrets.constants import VerifiedResult

from . import _scan


class Live:
    """The settings that a scan goes by, as they were when it began."""

    def __init__(self) -> None:
        settings = _scan.module('settings')
        self.get_settings, self.get_plugins, self.get_filters = (
            settings.get_settings, settings.get_plugins, settings.get_filters,
        )
        self.settings = self.get_settings()
        # Options are plain values, or lists of patterns.
        self.options = {
            path: {name: value[:] if type(value) is list else value for name, value in options.items()}
            for path, options in self.settings.filters.items()
        }
        self.filters = list(self.get_filters())
        self.list = self.get_plugins()
        self.line = None
        self.plugins = list(self.list)
        self.next = self.list, self.plugins
        self.states = [state_of(p) for p in self.plugins]
        self.types = [p.secret_type for p in self.plugins]
        self.caches = [self.get_settings, self.get_plugins, self.get_filters]
        self.words = self.model = None
        # One that is empty is made by the filter, if that is ever called.
        get_automaton = _scan.module('filters.wordlist').get_automaton if _scan.WORD_LIST in self.options else None
        if get_automaton and get_automaton.cache_info().currsize:
            self.words = get_automaton, _scan.Words(get_automaton())
            self.caches.append(get_automaton)
        get_model = _scan.module('filters.gibberish').get_model if _scan.GIBBERISH in self.options else None
        if get_model and get_model.cache_info().currsize:
            self.model = get_model, _scan.version_of(get_model())
            self.caches.append(get_model)

    def has_changed(self, line: int) -> bool:
        """To be asked after each secret, and whatever else may change something. `line` is any number for the line.

        Takes 3 us. Replaced functions would take 20 more, so those only count from the next call on."""
        if line != self.line:
            # Upstream asks for the plugins once for each line.
            self.line = line
            self.list, self.plugins = self.next
        # What has been emptied, upstream may load again, but only when it needs it.
        for function in self.caches:
            if not function.cache_info().currsize:
                return True
        plugins = self.get_plugins()
        if plugins is not self.list and [type(p) for p in plugins] != [type(p) for p in self.plugins]:
            return True
        if plugins is not self.next[0]:
            self.next = plugins, list(plugins)
        return (
            self.list != self.plugins or [state_of(p) for p in plugins] != self.states
            # If they were loaded again, upstream still goes through the old ones until this line is done.
            or plugins is not self.list and [state_of(p) for p in self.list] != self.states
            or self.get_filters() != self.filters
            or self.get_settings() is not self.settings or self.settings.filters != self.options
            or self.words is not None and not self.words[1].are_in(self.words[0]())
            or self.model is not None and _scan.version_of(self.model[0]()) != self.model[1]
        )


def state_of(plugin):
    """The options of a plugin. A custom one is only itself, as it may well count something."""
    return dict(vars(plugin)) if type(plugin).__module__.startswith('detect_secrets.plugins.') else id(plugin)


class Rest:
    """The lines that upstream's code would go through, to go on from any point among them."""

    def __init__(self, filename: str, lines: list, content: list, allowlisted: bool = False, **more) -> None:
        """`lines` are pairs of a number and a line as the plugins see it. `more` is for the plugins."""
        self.scan = _scan.module('core.scan')
        self.filename = filename
        self.lines = lines
        self.content = content
        self.allowlisted = allowlisted
        self.more = more

    def context(self, number: int):
        return self.scan.get_code_snippet(self.content, number)

    def go_on(self, index: int, plugins: list, position: int, plugin=None, secrets=(), raw: bool = False):
        """The plugin at `position` has looked at the line at `index`. `secrets` are those that the caller has yet to
        get from it, `raw` before any filter. `plugins` must be the very list that upstream goes through, as it notices
        what the program does to it."""
        number, line = self.lines[index]
        # `scan_line` counts its only line as 0.
        context = self.context(number or 1)
        for secret in secrets:
            if not raw or not self.scan._is_filtered_out(
                required_filter_parameters=['secret'], filename=self.filename, secret=secret.secret_value,
                plugin=plugin, line=line,
            ):
                yield from self.keep(secret, plugin, line, context)
        yield from self.ask(number, line, context, plugins, position + 1)
        yield from self.go_through(index + 1)

    def go_through(self, index: int):
        """`_process_line_based_plugins`, or `_scan_for_allowlisted_secrets_in_lines`, from this line on."""
        scan = self.scan
        for number, line in self.lines[index:]:
            context = self.context(number)
            known = {'filename': self.filename, 'line': line}
            if self.allowlisted:
                if not scan.is_line_allowlisted(**known, context=context):
                    continue
            else:
                known['context'] = context
            if not scan._is_filtered_out(required_filter_parameters=['line'], **known):
                yield from self.ask(number, line, context, scan.get_plugins(), 0)

    def ask(self, number: int, line: str, context, plugins: list, position: int):
        while position < len(plugins):
            plugin = plugins[position]
            for secret in self.scan._scan_line(
                plugin=plugin, filename=self.filename, line=line, line_number=number, context=context, **self.more,
            ):
                yield from self.keep(secret, plugin, line, context)
            position += 1

    def keep(self, secret, plugin, line: str, context):
        if self.allowlisted or not self.scan._is_filtered_out(
            required_filter_parameters=['context'], filename=secret.filename, secret=secret.secret_value,
            plugin=plugin, line=line, context=context,
        ):
            yield secret


def rest_of(filename: str, lines: list, allowlisted: bool = False) -> Rest:
    """From pairs of a number and a line as upstream reads it."""
    stripped = [(number, line.rstrip()) for number, line in lines]
    return Rest(filename, stripped, [line for _, line in (stripped if allowlisted else lines)], allowlisted)


def unverified(secret: str) -> VerifiedResult:
    return VerifiedResult.UNVERIFIED


# As upstream would mark it.
unverified.path = 'verify'
unverified.injectable_variables = {'secret'}


def find_again(live: Live, rest: Rest, index: int, position: int) -> list:
    """What a plugin found in a line before any filter, with the settings it had then."""
    plugin = copy.copy(live.plugins[position])
    vars(plugin).clear()
    vars(plugin).update(live.states[position])
    # Nothing was to be verified when upstream would have looked.
    plugin.verify = unverified
    number, line = rest.lines[index]
    return list(_scan.module('core.scan').call_function_with_arguments(
        plugin.analyze_line, filename=rest.filename, line=line, line_number=number, context=rest.context(number or 1),
        **rest.more,
    ))


class FileLines:
    """Reads the lines of a file that the library has scanned, once they are needed."""

    def __init__(self, filename: str, allowlisted: bool) -> None:
        self.filename = filename
        self.allowlisted = allowlisted
        self.rest = None

    def __call__(self, live: Live, number: int, kind: str, values: list):
        """The lines and the index of this one, in which a plugin has found `values`. `None` if they are not there."""
        if self.rest is None:
            try:
                for lines in _scan.module('core.scan')._get_lines_from_file(self.filename):
                    # The second time, upstream reads the file in another way, and only if the first found nothing.
                    rest = rest_of(self.filename, list(enumerate(lines, 1)), self.allowlisted)
                    if number <= len(lines) and has_all(live, rest, number - 1, kind, values):
                        self.rest = rest
                        break
            except OSError:
                pass
        return self.rest and (self.rest, number - 1)


def has_all(live: Live, rest: Rest, index: int, kind: str, values: list) -> bool:
    found = {secret.secret_value for secret in find_again(live, rest, index, live.types.index(kind))}
    return found.issuperset(values)


def hand_out(filename: str, found: list, find_lines):
    """The secrets that the library has `found`, as a number, type and value each, for as long as nothing changes."""
    live, scan = Live(), _scan.module('core.scan')
    for (number, kind), group in groupby(found, lambda item: item[:2]):
        values = [value for _, _, value in group]
        all_found = None
        if len(values) > 1:
            # Upstream's plugins return a set for each line. Its order also depends on secrets that a filter drops.
            all_found = ordered(live, find_lines, number, kind, values)
            if all_found:
                values = [value for value in all_found if value in values]
        for at, value in enumerate(values):
            yield scan.PotentialSecret(type=kind, filename=filename, secret=value, line_number=number)
            if live.has_changed(number):
                position = live.types.index(kind)
                all_found = all_found or ordered(live, find_lines, number, kind, values)
                if all_found is None:
                    # Nobody knows the other lines any more, so better say so than miss a secret.
                    raise RuntimeError(f'{filename} and the settings changed during a scan')
                rest, index = find_lines(live, number, kind, values)
                left = all_found[all_found.index(value) + 1:]
                yield from rest.go_on(index, live.list, position, live.plugins[position], [
                    scan.PotentialSecret(type=kind, filename=filename, secret=v, line_number=number) for v in left
                ], raw=True)
                return


def ordered(live: Live, find_lines, number: int, kind: str, values: list):
    """All that the plugin found in this line before any filter, in upstream's order. `None` if the line is gone."""
    place = find_lines(live, number, kind, values)
    if place is None:
        return None
    rest, index = place
    return [secret.secret_value for secret in find_again(live, rest, index, live.types.index(kind))]
