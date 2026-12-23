import os
import re
import sys

from detect_secrets.plugins.base import BasePlugin
from detect_secrets.plugins.base import RegexBasedDetector

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from ds_trace import record

record("import", __name__, __file__)

from detect_secrets.core.potential_secret import PotentialSecret

shared = []


class Counter(BasePlugin):
    """Remembers what it has seen, and reports secrets that are not on the line."""
    secret_type = 'Counter'

    def __init__(self):
        self.seen = 0
        record('counter')

    def analyze_string(self, string):
        yield string

    def analyze_line(self, filename, line, line_number, context):
        self.seen += 1
        shared.append(line_number)
        record('count', filename=filename, seen=self.seen, shared=len(shared), number=line_number, context=context)
        if self.seen % 7 == 0:
            return [
                PotentialSecret('Counter', filename, f'number {self.seen}', line_number),
                PotentialSecret('Other type', filename, line or 'empty', line_number, is_secret=self.seen % 2 == 0),
            ]
        return None


class Lazy(BasePlugin):
    secret_type = 'Lazy'

    def analyze_string(self, string):
        yield string

    def analyze_line(self, line, filename, **kwargs):
        record('lazy', filename=filename, line=line, extra=sorted(kwargs))
        for word in ('password', 'secret'):
            if word in line:
                record('lazy found', word=word)
                yield PotentialSecret('Lazy', filename, word)
        record('lazy done')
