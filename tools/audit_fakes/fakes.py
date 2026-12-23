#!/usr/bin/env python3
"""The reference with stand-ins for what its plugins look for. `fakes.blood` is the other half.

    .venv-plain/bin/python tools/audit_fakes/fakes.py audit b.json

Every plugin finds its own letter (`@` for the last one) followed by at least one of `BODY`. Class
names, options, `analyze_line` and verification stay as they are.
"""
import re
import sys

LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ@'
BODY = '[0-9_\u03a3\u0130\u00e9\u00dc\ud800-\udfff]'


def install() -> None:
    from detect_secrets.core.plugins.util import get_mapping_from_secret_type_to_class
    from detect_secrets.plugins import high_entropy_strings, keyword, mailchimp
    from detect_secrets.plugins.base import BasePlugin
    from detect_secrets.plugins.base import RegexBasedDetector
    from detect_secrets.util.filetype import FileType

    entropy = high_entropy_strings.HighEntropyStringsPlugin
    for letter, cls in zip(LETTERS, get_mapping_from_secret_type_to_class().values()):
        if issubclass(cls, RegexBasedDetector):
            cls.denylist = [re.compile(f'{letter}{BODY}+')]
            cls.analyze_string = RegexBasedDetector.analyze_string
        elif issubclass(cls, entropy):
            fake_entropy(cls, letter)

    # This one takes the secret apart, and the stand-in's isn't shaped like a real one.
    mailchimp.MailchimpDetector.verify = BasePlugin.verify

    # An empty secret is possible here, and only the first one on a line counts.
    keyword.QUOTES_REQUIRED_DENYLIST_REGEX_TO_GROUP = {re.compile(f'O({BODY}*)'): 1}
    keyword.REGEX_BY_FILETYPE = {FileType.YAML: {re.compile(f'"O({BODY}*)'): 1}}


def fake_entropy(cls, letter: str) -> None:
    from contextlib import contextmanager
    original = cls.__init__

    def __init__(self, *args, **kwargs):
        original(self, *args, **kwargs)
        self.regex = re.compile(f'(")({letter}{BODY}+)(\\1)')

    @contextmanager
    def non_quoted_string_regex(self, is_exact_match=True):
        quoted, self.regex = self.regex, re.compile(f'{letter}{BODY}+')
        try:
            yield
        finally:
            self.regex = quoted

    cls.__init__ = __init__
    cls.non_quoted_string_regex = non_quoted_string_regex
    cls.calculate_shannon_entropy = lambda self, data: float(sum(c in '0123456789' for c in data))


if __name__ == '__main__':
    from detect_secrets.main import main
    install()
    sys.exit(main())
