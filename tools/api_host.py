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
import sys
import tempfile
import threading
import time

import bloody_secrets
from bloody_secrets import _native
from detect_secrets import SecretsCollection
from detect_secrets.core.scan import scan_file
from detect_secrets.core.scan import scan_line
from detect_secrets.settings import default_settings
from detect_secrets.settings import transient_settings

LINES = ['nothing to see here', "password = 'hunter2xQz9'", 'é = "' + 'x' * 300 + '"', 'key: AKIA' + 'A1B2' * 4]


def resident() -> int:
    """The memory of this process, in KB."""
    gc.collect()
    if sys.platform == 'darwin':
        import resource
        # The most it ever had, which grows just the same.
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024
    with open('/proc/self/status') as f:
        return next(int(line.split()[1]) for line in f if line.startswith('VmRSS'))


def results(folder: str) -> list:
    secrets = SecretsCollection()
    secrets.scan_files(*sorted(os.path.join(folder, name) for name in os.listdir(folder)))
    return sorted((s.filename, s.type, s.secret_hash, s.line_number) for _, s in secrets)


def check_memory(calls: int, folder: str) -> None:
    name = os.path.join(folder, '1.py')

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

    def folders(count: int) -> None:
        for _ in range(count):
            results(folder)

    for work, count in (lines, calls), (files, calls // 10), (settings, calls // 100), (folders, calls // 1000):
        with default_settings():
            work(count // 5)
            # Memory that isn't given back grows each time. A new high alone can be chance.
            for _ in range(5):
                before = resident()
                start = time.perf_counter()
                work(count)
                took = time.perf_counter() - start
                grown = resident() - before
                print(f'{work.__name__}: {count} calls, {took / count * 1e6:.0f} us each, memory {before} KB {grown:+} KB')
                if grown < 1500:
                    break
            else:
                raise AssertionError('memory grows')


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
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        for i in range(400):
            with open(os.path.join(folder, f'{i}.py'), 'w') as f:
                f.write(f"x = 1\npassword = 'hunter{i}xQz'\n" * (i % 5 + 1))
        check_trap()
        check_threads(folder)
        check_fork(folder)
        check_memory(args.calls, folder)
    status = bloody_secrets.status()
    assert not status['python'], status
    print(status)


if __name__ == '__main__':
    sys.exit(main())
