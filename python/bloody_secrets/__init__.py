"""Makes `detect_secrets` fast. Importing `detect_secrets` loads this by itself.

`detect_secrets` is upstream's own Python code. This package replaces its scan functions with versions that ask a
native library, as long as the answer can't differ. Otherwise upstream's code runs, for example when something of
`detect_secrets` is mocked.
"""
from ._version import __version__


class NativeError(RuntimeError):
    """The native library failed. This is a bug in it, not in the scanned file.

    Set the environment variable `BLOODY_SECRETS_PYTHON=1` to do without the library.
    """


def status() -> dict:
    """What did the scans so far. For tests and bug reports.

    `native`, `mixed` and `python` count calls: by the library alone, by the library and Python together (custom
    code, verification), and by upstream's code alone. `reasons` counts why upstream's code was needed.
    """
    from . import _scan
    return {**_scan.COUNTS, 'reasons': dict(_scan.REASONS)}
