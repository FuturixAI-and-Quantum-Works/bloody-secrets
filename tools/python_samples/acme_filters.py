"""Filters of every shape. The name sorts before `detect_secrets`."""
from detect_secrets.filters.allowlist import is_line_allowlisted  # noqa: F401
from detect_secrets.filters.heuristic import is_sequential_string  # noqa: F401
from ds_trace import record

record('import', __name__)


def _drop(text) -> bool:
    return len(str(text)) % 5 == 0


def by_file(filename):
    record('by_file', filename=filename)
    return 'skipme' in filename


def by_line(line):
    record('by_line', line=line)
    return _drop(line)


def by_line_file(filename, line):
    record('by_line_file', filename=filename, line=line)
    return False


def by_context(context):
    record('by_context', context=context)
    return False


def by_line_context(line, context):
    record('by_line_context', line=line, context=context)
    return _drop(line)


def by_secret(secret):
    record('by_secret', secret=secret)
    return _drop(secret)


def by_secret_line(secret, line):
    record('by_secret_line', secret=secret, line=line)
    return _drop(secret + line)


def by_secret_plugin(secret, plugin):
    record('by_secret_plugin', secret=secret, plugin=plugin)
    return 'Entropy' in type(plugin).__name__


def by_secret_context(secret, context):
    record('by_secret_context', secret=secret, context=context)
    return _drop(secret)


def by_all(filename, secret, line, plugin, context=None):
    record('by_all', filename=filename, secret=secret, line=line, plugin=plugin, context=context)
    return False


def with_default(secret, limit=8):
    record('with_default', secret=secret, limit=limit)
    return len(secret) < limit


def with_rest(line, *rest, **more):
    record('with_rest', line=line, rest=rest, more=sorted(more))
    return False


def no_arguments():
    record('no_arguments')
    return True


def unknown_argument(line, nonsense):
    record('unknown_argument')
    return True


def type_error(secret):
    record('type_error', secret=secret)
    raise TypeError(secret)


def value_error(secret):
    if 'key' in secret.lower():
        raise ValueError(secret)
    return False


def os_error(line):
    if 'key' in line.lower():
        raise OSError(line)
    return False


def exits(filename):
    raise SystemExit(9)


def prints(secret):
    print('filter saw', secret)
    return False


def returns_text(secret):
    return secret[:1]


remember = []


def stateful(line):
    remember.append(line)
    record('stateful', count=len(remember))
    return len(remember) % 3 == 0


small = lambda secret: len(secret) < 12  # noqa: E731


class Callable:
    def __call__(self, secret):
        return True


instance = Callable()
constant = 5
