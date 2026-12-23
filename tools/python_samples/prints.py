import os
import re
import sys

from detect_secrets.plugins.base import BasePlugin
from detect_secrets.plugins.base import RegexBasedDetector

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from ds_trace import record

record("import", __name__, __file__)

import atexit

print('importing')
print('importing', file=sys.stderr)
atexit.register(print, 'the end')


class Printer(RegexBasedDetector):
    secret_type = 'Printer'
    denylist = [re.compile(r'key')]

    def __init__(self):
        print('init')

    def json(self):
        print('json')
        return super().json()

    def analyze_string(self, string):
        if 'key' in string:
            print('found', string)
        return super().analyze_string(string)
