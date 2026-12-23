import os
import re
import sys

from detect_secrets.plugins.base import BasePlugin
from detect_secrets.plugins.base import RegexBasedDetector

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from ds_trace import record

record("import", __name__, __file__)


class Static(BasePlugin):
    secret_type = 'Static'

    def analyze_string(self, string):
        yield string

    @staticmethod
    def analyze_line(line, context=None):
        record('static', line=line)
        return ()
