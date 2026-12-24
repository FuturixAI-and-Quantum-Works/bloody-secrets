"""Puts our functions into `detect_secrets`, and notices when anyone else changes it.

`detect_secrets/__init__.py` calls `install` before it imports anything else. From then on, every module of the
package is noted down right after it has run, before any other code can get at it.
"""
import base64
import builtins
import hashlib
import io
import json
import math
import os
import re
import sys
import warnings
from enum import Enum
from importlib.machinery import BYTECODE_SUFFIXES
from importlib.machinery import FileFinder
from importlib.machinery import SOURCE_SUFFIXES
from importlib.machinery import SourceFileLoader
from importlib.machinery import SourcelessFileLoader
from itertools import chain
from operator import attrgetter
from types import FunctionType
from types import ModuleType

# What pip leaves for the original package.
OTHER = 'detect_secrets-1.5.0.dist-info'
FOLDERS = (
    '', 'core', 'core/plugins', 'core/upgrades', 'core/usage', 'plugins', 'filters', 'filters/gibberish', 'transformers',
    'util', 'audit',
)
# What a scan runs through. Changes elsewhere don't matter to it.
WATCHED = re.compile(
    r'detect_secrets\.(settings|plugins|filters|transformers'
    r'|core|core\.(scan|secrets_collection|log|potential_secret|plugins)'
    r'|util|util\.(inject|code_snippet|path|filetype|importlib)'
    r'|plugins\..*|filters\..*|transformers\..*|core\.plugins\..*)',
)
# Imported by modules that a scan runs through, but not used by one.
UNUSED = {'colorize'}
# Names that Python itself adds to a module or a class after it has run.
OWN_NAMES = {
    '__warningregistry__', '__annotations__', '__annotations_cache__', '__annotate_func__', '__annotate__',
    '__abstractmethods__', '_abc_impl', '__slotnames__',
}


def outside() -> tuple:
    """Functions of the standard library that people replace, for example to fake files."""
    path = os.path
    return (
        builtins.open, io.open, os.stat, os.getcwd, path.isfile, path.join, path.splitext, path.basename, path.relpath,
        hashlib.sha1, re.compile, math.log, json.loads, base64.urlsafe_b64decode,
    )


def inner(value):
    """The function in a method, a property or a cache."""
    for name in ('__func__', 'fget', '__wrapped__'):
        value = getattr(value, name, None) or value
    return value


CODE = attrgetter('__code__')


class Watch:
    """Tells whether the watched modules are still as upstream wrote them."""

    def __init__(self) -> None:
        self.modules = {}
        # Every watched module and class, with a copy of its names.
        self.owners = []
        # Lists, sets and dictionaries among the values, with copies.
        self.containers = []
        self.views = []
        self.values = ()
        # Functions, and the code each came with.
        self.functions = []
        self.codes = []
        self.outside = outside()
        self.loading = re.compile, os.stat, os.path.join, os.path.splitext
        self.spoiled = ''

    def add(self, module: ModuleType) -> None:
        name = module.__name__
        if not WATCHED.fullmatch(name):
            return
        if name in self.modules:
            self.spoiled = f'{name} was loaded twice'
            return
        self.modules[name] = module
        self.note(module)
        for value in list(vars(module).values()):
            # Nobody replaces the members of an enumeration.
            if isinstance(value, type) and value.__module__ == name and not issubclass(value, Enum):
                self.note(value)
        self.values = tuple(chain.from_iterable(self.views))

    def note(self, owner) -> None:
        names = dict(vars(owner))
        self.owners.append((owner, names))
        self.views.append(vars(owner).values())
        for name, value in names.items():
            function = inner(value)
            if type(function) is FunctionType:
                self.functions.append(function)
                self.codes.append(function.__code__)
            # `__builtins__` is one, too.
            if not name.startswith('__') and type(value) in (list, set, dict):
                self.containers.append((value, value.copy()))

    def is_clean(self) -> bool:
        if self.spoiled or outside() != self.outside:
            return False
        try:
            if list(map(CODE, self.functions)) != self.codes:
                return False
            if tuple(chain.from_iterable(self.views)) != self.values and not self.look_closely():
                return False
        except Exception:
            # Another thread is changing something, or a replacement can't be compared.
            return False
        for value, copy in self.containers:
            if value != copy:
                return False
        return True

    def is_clean_in(self, part: str) -> bool:
        """The same for only some modules, by a pattern for their names."""
        return not self.spoiled and all(
            all(vars(owner).get(name) is value for name, value in names.items() if name not in OWN_NAMES)
            for owner, names in self.owners
            if re.match(part, owner.__name__ if isinstance(owner, ModuleType) else owner.__module__)
        )

    def look_closely(self) -> bool:
        """Accepts changes that upstream's code can't notice."""
        for owner, names in self.owners:
            now = dict(vars(owner))
            for name, value in names.items():
                if name in now and now[name] is value or name in OWN_NAMES or name in UNUSED:
                    continue
                return False
            for name in now.keys() - names.keys() - OWN_NAMES:
                # A new global matters only if it hides a built-in function, a new attribute always might.
                if not isinstance(owner, ModuleType) or hasattr(builtins, name):
                    return False
        # What there is besides `owners` may change again, and is then looked at again.
        self.values = tuple(chain.from_iterable(self.views))
        return True


WATCH = Watch()


class Loader(SourceFileLoader):
    def exec_module(self, module) -> None:
        super().exec_module(module)
        loaded(module)


class SourcelessLoader(SourcelessFileLoader):
    def exec_module(self, module) -> None:
        super().exec_module(module)
        loaded(module)


def loaded(module: ModuleType) -> None:
    from . import _scan
    replace = _scan.REPLACE.get(module.__name__)
    if replace and module.__name__ not in WATCH.modules:
        replace(module)
    WATCH.add(module)


def install(roots: list) -> None:
    """`roots` is the `__path__` of `detect_secrets`."""
    if os.environ.get('BLOODY_SECRETS_PYTHON'):
        return
    for root in roots:
        if os.path.exists(os.path.join(os.path.dirname(root), OTHER)):
            warnings.warn(
                'bloody-secrets and detect-secrets are both installed, and share their files. To remove one, '
                'uninstall both and install the other again.', RuntimeWarning, stacklevel=3,
            )
        for folder in FOLDERS:
            path = os.path.join(root, *folder.split('/')) if folder else root
            sys.path_importer_cache[path] = FileFinder(
                path, (Loader, SOURCE_SUFFIXES), (SourcelessLoader, BYTECODE_SUFFIXES),
            )
