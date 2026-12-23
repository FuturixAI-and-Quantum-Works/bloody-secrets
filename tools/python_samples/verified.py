import os
import re
import sys

from detect_secrets.plugins.base import BasePlugin
from detect_secrets.plugins.base import RegexBasedDetector

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from ds_trace import record

record("import", __name__, __file__)

from detect_secrets.constants import VerifiedResult


class Verified(RegexBasedDetector):
    secret_type = 'Verified'
    denylist = [re.compile(r'\b(yes|no|dunno|true|false)\w*', re.I), re.compile(r'(pass|sec|key)')]

    def verify(self, secret, context=None):
        record('verify', secret=secret, context=context)
        return {
            'yes': VerifiedResult.VERIFIED_TRUE, 'true': VerifiedResult.VERIFIED_TRUE, 'key': VerifiedResult.VERIFIED_TRUE,
            'no': VerifiedResult.VERIFIED_FALSE, 'false': VerifiedResult.VERIFIED_FALSE, 'sec': VerifiedResult.VERIFIED_FALSE,
        }.get(secret.lower(), VerifiedResult.UNVERIFIED)


class NeedsContext(RegexBasedDetector):
    secret_type = 'Needs context'
    denylist = [re.compile(r'\d\d+')]

    def verify(self, secret, context):
        return VerifiedResult.VERIFIED_TRUE if int(secret[:9]) % 2 else VerifiedResult.VERIFIED_FALSE

    def format_scan_result(self, secret):
        return f'found {secret.secret_value} ' + super().format_scan_result(secret)
