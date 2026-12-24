"""The reference's side of `tools/verify_gate.py`, which starts it inside `tools/verify_jail.py`.

Reads one job per line and answers with one line of JSON. Each job runs in a fork, so that nothing is
left over from the one before. Only the clock is replaced, and with
`PYTHONHASHSEED=0` the random order of a set; `requests` and everything else are as installed.
"""
import contextlib
import datetime
import hashlib
import http.cookiejar
import io
import json
import multiprocessing
import os
import sys
import tempfile
import traceback
import types
import warnings

warnings.simplefilter('ignore')

import requests    # noqa: E402, F401
from detect_secrets import main    # noqa: E402
from detect_secrets import pre_commit_hook    # noqa: E402
from detect_secrets.core import scan    # noqa: E402
from detect_secrets.core.plugins import initialize    # noqa: E402
from detect_secrets.core.usage import ParserBuilder    # noqa: E402
from detect_secrets.plugins import aws    # noqa: E402
from detect_secrets.plugins import base    # noqa: E402
from detect_secrets.plugins import high_entropy_strings    # noqa: E402
from detect_secrets.plugins import ibm_cos_hmac    # noqa: E402
from detect_secrets.settings import get_settings    # noqa: E402
from detect_secrets.settings import transient_settings    # noqa: E402
from detect_secrets.util.code_snippet import get_code_snippet    # noqa: E402

POLICY = 'detect_secrets.filters.common.is_ignored_due_to_verification_policies'


class ByPosition(set):
    """The set a plugin returns, with its secrets in the order of the line instead of a random one.

    Python's hash seed picks the order, so any order is one that the original can have.
    """
    line = ''

    def __iter__(self):
        return iter(sorted(super().__iter__(), key=lambda s: (self.line.find(s.secret_value), len(s.secret_value))))


def fix_order() -> None:
    def scan_line(plugin, *args, line, **kwargs):
        ByPosition.line = line
        yield from real(*args, plugin=plugin, line=line, **kwargs)

    real, scan._scan_line = scan._scan_line, scan_line
    base.set = high_entropy_strings.set = ByPosition


def stop_clock(now: int) -> None:
    class Fixed(datetime.datetime):
        @classmethod
        def utcnow(cls):
            return cls(1970, 1, 1) + datetime.timedelta(seconds=now)

    aws.datetime = Fixed
    ibm_cos_hmac.datetime = types.SimpleNamespace(datetime=Fixed)
    clock = types.SimpleNamespace(**vars(http.cookiejar.time))
    clock.time = lambda: float(now)
    http.cookiejar.time = clock


def set_level(level: str) -> None:
    """`level` is JSON for `min_level`, or `off`, or `missing`."""
    filters = get_settings().filters
    if level == 'off':
        get_settings().disable_filters(POLICY)
    elif level == 'missing':
        filters[POLICY] = {}
    else:
        filters[POLICY] = {'min_level': json.loads(level)}


def one_line(job: dict) -> list:
    """One plugin on one line: `analyze_line`, then the policy filter."""
    with open(job['files'][0]) as f:
        lines = [line.rstrip() for line in f.readlines()]
    with transient_settings({'plugins_used': [{'name': job['plugin']}]}):
        set_level(job['level'])
        plugin = initialize.from_plugin_classname(job['plugin'])
        at = job['at']
        context = get_code_snippet(lines, at + 1)
        ByPosition.line = lines[at]
        found = scan.call_function_with_arguments(
            plugin.analyze_line, filename='f', line=lines[at], line_number=at + 1, context=context)
        out = []
        for secret in found:
            # Exactly the call that ends `_process_line_based_plugins`, with this filter alone.
            scan.get_filters_with_parameter = lambda *names: [
                f for f in scan.get_filters() if f.path == POLICY and set(names) <= f.injectable_variables]
            dropped = scan._is_filtered_out(
                required_filter_parameters=['context'], filename='f', secret=secret.secret_value, plugin=plugin,
                line=lines[at], context=context)
            out.append([hashlib.sha1(secret.secret_value.encode()).hexdigest(), secret.is_verified, not dropped])
        return sorted(out)


def whole(job: dict):
    flags = {'off': ['--no-verify'], '3': ['--only-verified']}.get(job['level'], [])
    if job['level'] not in ('off', '2', '3'):
        parse = ParserBuilder.parse_args

        def parse_args(self, argv=None):
            args = parse(self, argv)
            set_level(job['level'])
            return args

        ParserBuilder.parse_args = parse_args
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        if job['mode'] == 'hook':
            pre_commit_hook.main([*flags, '--json', *job['files']])
        elif job['mode'] == 'string':
            main.main(['-c', '1', 'scan', *flags, '--string', job['text']])
        else:
            only = ['--only-allowlisted'] if job['mode'] == 'allowed' else []
            main.main(['-c', '1', 'scan', *flags, *only, *job['files']])
    if job['mode'] == 'string':
        return out.getvalue()
    return json.loads(out.getvalue() or '{"results": {}}')['results']


def crashed(error: Exception) -> dict:
    return {
        'crash': [c.__name__ for c in type(error).__mro__], 'text': str(error)[:300],
        'traceback': ''.join(traceback.format_exception(error)).encode('utf-8', 'backslashreplace').decode(),
    }


def program(job: dict) -> dict:
    """The real command line, as a process of its own would see it."""
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        os.dup2(out.fileno(), 1)
        os.dup2(err.fileno(), 2)
        sys.argv = [job['program'], *job['argv']]
        crash = {}
        try:
            status = (pre_commit_hook if job['program'].endswith('hook') else main).main(job['argv']) or 0
        except SystemExit as error:
            status = error.code or 0
        except (Exception, RecursionError) as error:
            status, crash = 1, crashed(error)
        sys.stdout.flush()
        sys.stderr.flush()
        said = []
        for stream in (out, err):
            stream.seek(0)
            said.append(stream.read().decode('utf-8', 'replace'))
        return {'status': status, 'stdout': said[0], 'stderr': said[1], **crash}


def run(job: dict) -> dict:
    seed = os.environ['PYTHONHASHSEED']
    os.environ.clear()
    os.environ.update(job['env'])
    if multiprocessing.get_start_method() == 'spawn':
        # On a Mac, worker processes start afresh, so they have to be told.
        os.environ['PYTHONHASHSEED'] = seed
        if 'argv' not in job:
            os.environ['VERIFY_NOW'] = str(job['now'])
    os.chdir(job['folder'])
    if 'argv' in job:
        sys.path[1:1] = filter(None, [job['env'].get('PYTHONPATH')])
        return program(job)
    stop_clock(job['now'])
    try:
        return {'result': one_line(job) if job['mode'] == 'line' else whole(job)}
    except (Exception, RecursionError) as error:
        return crashed(error)


def answer_jobs() -> None:
    for text in sys.stdin:
        reader, writer = os.pipe()
        child = os.fork()
        if not child:
            os.close(reader)
            with os.fdopen(writer, 'w') as pipe:
                pipe.write(json.dumps(run(json.loads(text))))
            os._exit(0)
        os.close(writer)
        with os.fdopen(reader) as pipe:
            answer = pipe.read()
        os.waitpid(child, 0)
        print(answer or '{"died": true}', flush=True)


if os.environ['PYTHONHASHSEED'] == '0':
    fix_order()

if __name__ == '__main__':
    answer_jobs()
elif 'VERIFY_NOW' in os.environ:
    stop_clock(int(os.environ['VERIFY_NOW']))
