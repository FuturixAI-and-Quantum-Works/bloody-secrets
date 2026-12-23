import os
import re
import sys

from detect_secrets.plugins.base import BasePlugin
from detect_secrets.plugins.base import RegexBasedDetector

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from ds_trace import record

record("import", __name__, __file__)

from detect_secrets.plugins.aws import AWSKeyDetector  # noqa: F401
from detect_secrets.plugins.high_entropy_strings import Base64HighEntropyString
from detect_secrets.plugins.keyword import KeywordDetector


class Zebra(RegexBasedDetector):
    secret_type = 'Zebra'
    denylist = [re.compile(r'key'), re.compile(r'(sec)(ret)')]


class Ant(BasePlugin):
    secret_type = 'Ant'

    def __init__(self, size=3, names=('a', 1.5, None), nested=None):
        self.size, self.names = size, names
        record('ant', size=size)

    def analyze_string(self, string):
        for word in string.split():
            if len(word) == self.size:
                yield word

    def json(self):
        return {**super().json(), 'size': self.size, 'names': self.names, 'nested': {'b': [1.0, 'é\ud800'], 'a': {}}}


class Loud(KeywordDetector):
    secret_type = 'Loud keyword'

    def analyze_line(self, filename, line, line_number=0, context=None, raw_context=None, **kwargs):
        record('loud', filename=filename, line=line, line_number=line_number, context=context, extra=kwargs)
        return super().analyze_line(filename=filename, line=line.upper(), line_number=line_number, context=context, **kwargs)


class Entropy(Base64HighEntropyString):
    secret_type = 'Custom entropy'


class NotReady(BasePlugin):
    """Abstract, because it has no secret type."""

    def analyze_string(self, string):
        yield string


class _Hidden(Zebra):
    secret_type = 'Hidden'
