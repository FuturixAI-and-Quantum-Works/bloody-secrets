"""Runs the reference many times without paying for Python's start-up each time.

Started by `fuzz.py` with the reference's interpreter: fuzz_server.py READ_FD WRITE_FD. For every line of
JSON it gets, it forks, and the child becomes the program: its own arguments, folder and standard
streams, nothing cached yet. It answers with the exit status.

Two things differ from the real program. Scans use one worker process, so the log has an order and the
machine isn't flooded. And after a successful scan the worker may finish: the real program kills it at
the moment it would write out what custom code printed, so whether that appears is chance. `fuzz.py`
checks a sample, and every difference, with the real program.
"""
import importlib
import json
import multiprocessing as mp
import multiprocessing.pool
import os
import pkgutil
import signal
import sys

import detect_secrets.audit
import detect_secrets.filters
import detect_secrets.main
import detect_secrets.plugins
import detect_secrets.pre_commit_hook
import detect_secrets.transformers
from detect_secrets.plugins.base import BasePlugin

for package in (detect_secrets.filters, detect_secrets.plugins, detect_secrets.transformers, detect_secrets.audit):
    for found in pkgutil.iter_modules(package.__path__):
        importlib.import_module(f'{package.__name__}.{found.name}')
for name in ('ahocorasick', 'gibberish_detector.detector', 'gibberish_detector.serializer'):
    try:
        importlib.import_module(name)
    except ImportError:
        pass


def leave_pool(pool, kind, error, trace) -> None:
    """`Pool.__exit__`, which only terminates. After a failed scan that is still all it does."""
    if kind is None:
        pool.close()
        pool.join()
    pool.terminate()


multiprocessing.pool.Pool.__exit__ = leave_pool
real_pool = mp.Pool
mp.cpu_count = lambda: 1
mp.Pool = lambda processes=None, **kwargs: real_pool(processes=processes and min(processes, 1), **kwargs)


def every_answer(line: str) -> str:
    """`scan_adhoc_string`, but with all answers a plugin's row can have, not the last one of a set."""
    rows = {plugin.secret_type: [] for plugin in detect_secrets.main.get_plugins()}
    for secret in detect_secrets.main.scan_line(line):
        text = detect_secrets.main.plugins.initialize.from_secret_type(secret.type).format_scan_result(secret)
        rows[secret.type].append(text)
    names = {plugin.__class__.__name__: rows[plugin.secret_type] or ['False'] for plugin in detect_secrets.main.get_plugins()}
    width = max(map(len, names))
    return '\n'.join('\x1f'.join(f'{name:{width}}: {text}' for text in names[name]) for name in sorted(names))


PROGRAMS = {'detect-secrets': detect_secrets.main.main, 'detect-secrets-hook': detect_secrets.pre_commit_hook.main}
requests = os.fdopen(int(sys.argv[1]), 'r')
answers = int(sys.argv[2])
while True:
    line = requests.readline()
    if not line:
        os._exit(0)
    job = json.loads(line)
    child = os.fork()
    if child == 0:
        break
    status = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
    try:
        os.killpg(child, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    os.write(answers, f'{status}\n'.encode())

os.setpgid(0, 0)
signal.alarm(job['timeout'])
os.close(answers)
os.close(requests.fileno())
os.chdir(job['cwd'])
os.environ.clear()
os.environ.update(job['env'])
# This program's folder is not on the real program's path.
sys.path[0] = os.path.dirname(job['program'])
for stream, (path, flags) in enumerate((
    (job['stdin'], os.O_RDONLY), (job['stdout'], os.O_WRONLY | os.O_TRUNC), (job['stderr'], os.O_WRONLY | os.O_TRUNC),
)):
    opened = os.open(path, flags)
    os.dup2(opened, stream)
    os.close(opened)
sys.argv = [job['program'], *job['args']]
if job['unverified']:
    # `analyze_line` then gives what it gives without the verification filter, but the filter stays in the settings.
    todo = [BasePlugin]
    while todo:
        plugin = todo.pop()
        todo += plugin.__subclasses__()
        plugin.verify = BasePlugin.verify
if job['every']:
    detect_secrets.main.scan_adhoc_string = every_answer
sys.exit(PROGRAMS[job['name']]())
