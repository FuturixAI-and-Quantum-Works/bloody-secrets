import os
import re
import sys

from detect_secrets.plugins.base import BasePlugin
from detect_secrets.plugins.base import RegexBasedDetector

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from ds_trace import record

record("import", __name__, __file__)

class Needy(RegexBasedDetector):
    secret_type = 'Needy'
    denylist = ()

    def __init__(self, thing):
        pass
