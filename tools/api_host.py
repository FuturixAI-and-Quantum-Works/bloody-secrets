#!/usr/bin/env python3
"""Checks that the library is a good guest in the Python process that loads it.

    PYTHON tools/api_host.py [--calls 1000000]

where PYTHON has our wheel installed. It checks that memory doesn't grow over many small calls, that a child made
with `fork` can scan after the parent used native threads, that threads don't disturb each other, that Ctrl-C and
garbage collection work in between, and that a trap in the library becomes a Python exception.
"""
import argparse
import ctypes
import gc
import multiprocessing
import os
import subprocess
import sys
import tempfile
import threading
import time

import bloody_secrets
from bloody_secrets import _native
from bloody_secrets import _scan
from detect_secrets import SecretsCollection
from detect_secrets.core.scan import scan_file
from detect_secrets.core.scan import scan_line
from detect_secrets.settings import default_settings
from detect_secrets.settings import transient_settings

ROUNDS = 6
LINES = ['nothing to see here', "password = 'hunter2xQz9'", 'é = "' + 'x' * 300 + '"', 'key: AKIA' + 'A1B2' * 4]


def resident() -> int:
    """In KB, right now. The most it ever had would hide a small leak behind an earlier peak."""
    if sys.platform == 'darwin':
        return int(subprocess.run(['ps', '-o', 'rss=', '-p', str(os.getpid())], stdout=subprocess.PIPE, check=True).stdout)
    with open('/proc/self/status') as f:
        return next(int(line.split()[1]) for line in f if line.startswith('VmRSS'))


def results(folder: str) -> list:
    secrets = SecretsCollection()
    secrets.scan_files(*sorted(os.path.join(folder, name) for name in os.listdir(folder)))
    return sorted((s.filename, s.type, s.secret_hash, s.line_number) for _, s in secrets)


def grows(work, count: int) -> bool:
    """Whether memory grows by half a KB or more for each call, steadily. A single round can do so by chance."""
    work(count // 2)
    quiet, name = 0, work.__name__.replace('_', ' ')
    for _ in range(ROUNDS):
        before = resident()
        start = time.perf_counter()
        work(count)
        took = time.perf_counter() - start
        grown = resident() - before
        print(f'{name}: {count} calls, {took / count * 1e6:.0f} us each, memory {before} KB {grown:+} KB', flush=True)
        quiet += grown < count / 2
        if quiet == 2:
            return False
    return True


def check_memory(calls: int, folder: str) -> None:
    """Every kind of work that could leave something behind, at least 3,000 times in each round."""
    name = os.path.join(folder, '1.py')
    # Enough for `scan_files` to start two threads.
    few = [os.path.join(folder, f'{i}.py') for i in range(64)]
    kept = []

    def lines(count: int) -> None:
        for i in range(count):
            list(scan_line(LINES[i % len(LINES)]))

    def files(count: int) -> None:
        for _ in range(count):
            list(scan_file(name))

    def settings(count: int) -> None:
        for i in range(count):
            with transient_settings({'plugins_used': [{'name': 'Base64HighEntropyString', 'limit': i % 700 / 100}]}):
                list(scan_line(LINES[i % len(LINES)]))

    def scan_files_with_our_threads(count: int) -> None:
        for _ in range(count):
            SecretsCollection().scan_files(*few)

    def scan_file_in_short_lived_threads(count: int) -> None:
        """As a web server does, eight at a time."""
        for _ in range(count // 8):
            threads = [threading.Thread(target=files, args=(1,)) for _ in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()

    def sessions_closed_by_other_threads(count: int) -> None:
        """By threads that did nothing else with the library, so that they have no `_native.Guest`."""
        config = next(iter(_scan.NATIVE.scanners.values())).config
        for _ in range(count):
            held = [_native.Session(_native.load(), config)]
            thread = threading.Thread(target=held.clear)
            thread.start()
            thread.join()

    def leak(count: int) -> None:
        for _ in range(count):
            kept.append(bytearray(os.urandom(1024)))

    with default_settings():
        growing = [work.__name__ for work, count in (
            (lines, calls), (files, calls // 10), (settings, calls // 100),
            (scan_files_with_our_threads, calls // 100), (scan_file_in_short_lived_threads, calls // 10),
            (sessions_closed_by_other_threads, 3000),
        ) if grows(work, max(count, 3000))]
    def without_our_guest(count: int) -> None:
        scan_file_in_short_lived_threads(count)

    # Not a failure: this shows what `_native.Guest` is for. The library alone loses memory on macOS.
    enter, _native.enter = _native.enter, lambda library: None
    with default_settings():
        loses = grows(without_our_guest, 3000)
    _native.enter = enter
    print(f'threads that end without telling the library {"lose" if loses else "do not lose"} memory here')
    if growing:
        raise AssertionError(f'memory grows: {growing}')
    assert grows(leak, 3000), 'this check misses a leak of 1 KB for each call'


def in_child(folder: str, queue) -> None:
    with default_settings():
        queue.put((results(folder), len(list(scan_line(LINES[1]))), bloody_secrets.status()['python']))


def check_fork(folder: str) -> None:
    with default_settings():
        expected = results(folder)
        for method in 'fork', 'spawn', 'forkserver':
            context = multiprocessing.get_context(method)
            queue = context.Queue()
            children = [context.Process(target=in_child, args=(folder, queue)) for _ in range(4)]
            for child in children:
                child.start()
            for _ in children:
                assert queue.get(timeout=120) == (expected, 1, 0)
            for child in children:
                child.join()
                assert child.exitcode == 0

        # Now while other threads are inside the library.
        stop = threading.Event()

        def busy() -> None:
            while not stop.is_set():
                results(folder)

        threads = [threading.Thread(target=busy) for _ in range(4)]
        for thread in threads:
            thread.start()
        for _ in range(50):
            child = os.fork()
            if not child:
                os._exit(0 if len(list(scan_line(LINES[1]))) == 1 and results(folder) == expected else 1)
            for _ in range(6000):
                done, status = os.waitpid(child, os.WNOHANG)
                if done:
                    break
                time.sleep(.01)
            else:
                os.kill(child, 9)
                raise AssertionError('a child hangs')
            assert status == 0, status
        stop.set()
        for thread in threads:
            thread.join()
    print('fork, spawn and forkserver: fine, also while other threads scan')


def check_threads(folder: str) -> None:
    wrong = []
    with default_settings():
        expected = results(folder), [len(list(scan_line(line))) for line in LINES]

        def work() -> None:
            for _ in range(60):
                if (results(folder), [len(list(scan_line(line))) for line in LINES]) != expected:
                    wrong.append(1)

        threads = [threading.Thread(target=work) for _ in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    assert not wrong
    print('threads: fine')


def check_start(folder: str) -> None:
    """Threads that all scan first, half of them with upstream's code, must not make each other's modules look odd."""
    code = """
import sys, threading, bloody_secrets
from detect_secrets import SecretsCollection
from detect_secrets.core.scan import scan_file, scan_line
from detect_secrets.settings import default_settings
gate = threading.Barrier(8)
def work(i):
    gate.wait()
    list(scan_file(sys.argv[1] if i % 2 else type('Name', (str,), {})(sys.argv[1])))
with default_settings():
    list(scan_file(sys.argv[1]))
    threads = [threading.Thread(target=work, args=(i,)) for i in range(8)]
    for thread in threads: thread.start()
    for thread in threads: thread.join()
    before = bloody_secrets.status()['native']
    list(scan_file(sys.argv[1]))
    sys.exit(bloody_secrets.status()['native'] - before != 1)
"""
    name = os.path.join(folder, '1.py')
    slow = sum(subprocess.run([sys.executable, '-c', code, name]).returncode for _ in range(60))
    assert not slow, f'{slow} of 60 programs stayed at the speed of the original'
    print('first scans in threads: fine')


# Programs in which the library is used late in the life of a thread or of the process. A mistake would end the program.
LATE = {
    'a session that dies after the guest of its thread': """
local, late = threading.local(), []
class Last:
    def __del__(self):
        late.append(_native.THREAD.__dict__.get('guest') is None)
        self.session = None
def work():
    # Python drops the values of a thread in the order in which they came.
    first = threading.local()
    list(scan_file(name))
    local.last = Last()
    local.last.session = new_session()
    local.session = new_session()
for _ in range(300):
    run(work)
assert len(late) == 300
""",
    'sessions closed by a thread that never used the library': """
for _ in range(300):
    held = [new_session() for _ in range(3)]
    run(held.clear)
""",
    'sessions closed by the garbage collector in another thread': """
gc.disable()
def tie():
    ring = [new_session()]
    ring.append(ring)
for i in range(300):
    if i % 2:
        run(tie)
    else:
        tie()
    run(gc.collect)
""",
    'sessions that go from thread to thread': """
for _ in range(300):
    held = []
    run(lambda: held.append(new_session()))
    run(lambda: held[0].ask(held[0].library.bloody_line, b'x', 1))
    run(held.clear)
""",
    'a scan that one thread starts and others go on with': """
for _ in range(300):
    scan = scan_file(name)
    run(lambda: next(scan, None))
    run(lambda: next(scan, None))
    run(lambda: scan.close())
""",
    'leaving again and again': """
library = _native.load()
def work():
    session = new_session()
    for _ in range(5):
        library.blood_thread_leave()
        session.ask(library.bloody_line, b"password = 'hunter2xQz9'", 24)
        library.blood_thread_leave()
        list(scan_file(name))
for _ in range(300):
    run(work)
work()
""",
    'fork in a thread with a small stack': """
nested = name + '.yaml'
with open(nested, 'w') as file:
    file.write(''.join(' ' * i + 'k:\\n' for i in range(60)) + ' ' * 60 + 'password: hunter2xQz9\\n')
expected = len(list(scan_file(nested)))
def fork(enough):
    child = os.fork()
    if not child:
        # Python calls this thread the main one now.
        ok = False
        try:
            before = bloody_secrets.status()['native']
            ok = _native.has_stack() == enough and len(list(scan_file(nested))) == expected
            ok = ok and bloody_secrets.status()['native'] - before == enough
        finally:
            os._exit(not ok)
    assert os.waitpid(child, 0)[1] == 0, enough
fork(True)
# Once in a thread that knows its stack already, and once in one that doesn't.
for first in (lambda: None), _native.has_stack:
    for size in 128 << 10, 256 << 10, 4 << 20:
        threading.stack_size(size)
        run(lambda: (first(), fork(size > 1 << 20)))
threading.stack_size(0)
""",
    'settings that push others out': """
def work(i):
    with threading.Lock():
        for limit in range(12):
            _scan.NATIVE.scanner((('HexHighEntropyString', (('limit', (i * 12 + limit) % 800 / 100),)),), ())
for i in range(100):
    threads = [threading.Thread(target=work, args=(i * 4 + j,)) for j in range(4)]
    for thread in threads: thread.start()
    for thread in threads: thread.join()
""",
}
ENDS = {
    'the end of the program with open sessions': """
held = [new_session() for _ in range(5)]
builtins.held = [new_session()]
local = threading.local()
local.session = new_session()
unfinished = scan_file(name)
next(unfinished)
""",
    'the end of the program while other threads scan': """
def work():
    while True:
        list(scan_file(name))
        SecretsCollection().scan_files(*[name] * 40)
for _ in range(6):
    threading.Thread(target=work, daemon=True).start()
time.sleep(random.random() / 50)
""",
    'fork while other threads scan': """
stop, expected = False, len(list(scan_file(name)))
def work():
    while not stop:
        list(scan_file(name))
threads = [threading.Thread(target=work) for _ in range(5)]
for thread in threads: thread.start()
held = [new_session()]
def fork_and_scan():
    for i in range(4):
        child = os.fork()
        if not child:
            ok = False
            try:
                found = SecretsCollection()
                found.scan_files(*[name] * 40)
                run(held.clear)
                ok = len(list(scan_file(name))) == expected and len(found.data) == 1
            finally:
                if not ok: os._exit(9)
            # As a program ends, with everything that Python then does.
            if i % 2: sys.exit(0)
            sys.stdout.flush(); sys.stderr.flush()
            os._exit(0)
        assert os.waitpid(child, 0)[1] == 0
try: fork_and_scan()
finally: stop = True
for thread in threads: thread.join()
""",
}
START = """
import builtins, gc, os, random, sys, threading, time, warnings
warnings.filterwarnings('ignore', category=DeprecationWarning)
import bloody_secrets
from bloody_secrets import _native, _scan
from detect_secrets import SecretsCollection
from detect_secrets.core.scan import scan_file, scan_line
from detect_secrets.settings import get_settings
name = sys.argv[1]
def run(work):
    errors = []
    def safe():
        try: work()
        except BaseException as error: errors.append(error)
    thread = threading.Thread(target=safe)
    thread.start()
    thread.join()
    if errors: raise errors[0]
get_settings().configure_plugins([{'name': 'KeywordDetector'}, {'name': 'HexHighEntropyString', 'limit': 3}])
list(scan_file(name))
assert bloody_secrets.status()['native'] == 1
def new_session():
    session = _native.Session(_native.load(), next(iter(_scan.NATIVE.scanners.values())).config)
    session.ask(session.library.bloody_line, b"password = 'hunter2xQz9'", 24)
    return session
"""


def check_late(folder: str, rounds: int) -> None:
    name = os.path.join(folder, '1.py')
    for programs, times in (LATE, 1), (ENDS, rounds):
        for title, code in programs.items():
            for _ in range(times):
                done = subprocess.run(
                    [sys.executable, '-X', 'faulthandler', '-c', START + code, name], stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, timeout=60,
                )
                assert (done.returncode, done.stdout, done.stderr) == (0, b'', b''), (title, done.returncode, done.stderr)
            print(f'{title}: fine', flush=True)


def check_trap() -> None:
    """A null pointer with a length makes the library trap."""
    from bloody_secrets import _scan
    with default_settings():
        list(scan_line(LINES[1]))
        scanner = list(_scan.NATIVE.scanners.values())[-1]
        for _ in range(200):
            session = _native.Session(_native.load(), scanner.config)
            try:
                session.ask(session.library.bloody_files, ctypes.c_char_p(None), 5, 0)
            except _native.NativeError as error:
                message = str(error)
            else:
                raise AssertionError('no exception')
        # The library remembers that. It must not turn a refusal into an error.
        broken, fine = (_native.Session(_native.load(), scanner.config) for _ in range(2))
        try:
            broken.ask(broken.library.bloody_files, ctypes.c_char_p(None), 5, 0)
        except _native.NativeError:
            assert broken.failed and broken.library.blood_last_trap_code()
        refused = b"password = '\xff'"
        for ask in (
            lambda: fine.ask(fine.library.bloody_line, refused, len(refused)),
            lambda: _native.Session(_native.load(), b'{}'),
        ):
            try:
                ask()
            except _native.Refused:
                pass
            assert not fine.failed
        assert len(list(scan_line(LINES[1]))) == 1
    print('trap:', message)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--calls', type=int, default=1_000_000)
    parser.add_argument('--rounds', type=int, default=200, help='how often to try each way in which a program can end')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        for i in range(400):
            with open(os.path.join(folder, f'{i}.py'), 'w') as f:
                f.write(f"x = 1\npassword = 'hunter{i}xQz'\n" * (i % 5 + 1))
        # First, as memory that other work has given back could take up what a leak needs.
        check_memory(args.calls, folder)
        check_start(folder)
        check_late(folder, args.rounds)
        check_trap()
        check_threads(folder)
        check_fork(folder)
    status = bloody_secrets.status()
    assert not status['python'], status
    print(status)


if __name__ == '__main__':
    sys.exit(main())
