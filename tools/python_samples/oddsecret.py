import os
import re
import sys

from detect_secrets.plugins.base import BasePlugin
from detect_secrets.plugins.base import RegexBasedDetector

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from ds_trace import record

record("import", __name__, __file__)

from detect_secrets.core.potential_secret import PotentialSecret


class Odd(BasePlugin):
    secret_type = 'Odd'

    def analyze_string(self, string):
        yield string

    def analyze_line(self, filename, line, line_number):
        if 'key' in line:
            first = PotentialSecret('Odd', 'elsewhere/x.py', 'moved', line_number)
            second = PotentialSecret('Odd', filename, 'é' * 3, 0)
            second.secret_hash = 'f' * 40
            second.is_verified = True
            third = PotentialSecret('Odd "quoted"\n', filename, line * 2, line_number + 1000)
            return [first, second, third]
