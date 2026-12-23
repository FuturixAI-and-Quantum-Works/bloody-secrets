import os
import re
import sys

from detect_secrets.plugins.base import BasePlugin
from detect_secrets.plugins.base import RegexBasedDetector

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from ds_trace import record

record("import", __name__, __file__)

class HippoDetector(RegexBasedDetector):
    secret_type = 'Hippo'
    denylist = (re.compile(r'(hippo\w*)', re.IGNORECASE),)

    def analyze_string(self, string):
        record('hippo', string=string)
        yield from super().analyze_string(string)
