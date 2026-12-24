"""Calls the native library, `src/api`."""
import ctypes
import os
import platform
import sys
import threading

from . import NativeError
from ._scan import Unsure

# Must match `VERSION` in src/api/api.blood.
VERSION = 1
NAME = 'libbloody.dylib' if sys.platform == 'darwin' else 'libbloody.so'
# Most answers fit. The buffer is kept with its session.
SIZE = 1 << 16
ALLOWLISTED = 1
# What the library uses on x86-64 (`x86-64-v3`), as Linux calls it. Processors have all of it since about 2013.
CPU_NEEDS = {'avx2', 'bmi1', 'bmi2', 'f16c', 'fma', 'abm', 'movbe'}


# Nested YAML makes the library use up to 192 KB, and running out of stack would end the whole program.
STACK = 512 << 10
# From <elf.h>.
AT_RANDOM = 25
THREAD = threading.local()


# The threads that have a `Guest`, or need none.
ENTERED = set()


class Guest:
    """What a thread has of the library. Python drops it in the thread, right before that ends.

    The library gives a thread's memory back when it ends, too. But it finds that through variables of the thread, and
    macOS has dropped those by then, which would lose 33 KB for each thread.

    The library can still be called after `leave`: it has forgotten what it gave back, and starts afresh.
    """

    def __init__(self, library) -> None:
        self.thread = threading.get_ident()
        self.leave = library.blood_thread_leave
        ENTERED.add(self.thread)

    # Python may have cleared the names of this module when it ends.
    def __del__(self, entered=ENTERED, get_ident=threading.get_ident) -> None:
        entered.discard(self.thread)
        # After a fork, the child drops those of threads that it doesn't have.
        if self.thread == get_ident():
            self.leave()


def enter(library) -> None:
    """To be called in each thread before it uses the library."""
    try:
        THREAD.guest
    except AttributeError:
        if threading.get_ident() == threading.main_thread().ident:
            # It ends with the process, so nothing is lost.
            ENTERED.add(threading.get_ident())
            THREAD.guest = None
        else:
            THREAD.guest = Guest(library)


def has_stack() -> bool:
    """Whether this thread has enough stack for the library. Programs can make threads with only 32 KB."""
    try:
        return THREAD.has_stack
    except AttributeError:
        THREAD.has_stack = found = stack_size() >= STACK
        return found


def stack_size() -> int:
    libc = ctypes.CDLL(None)
    libc.pthread_self.restype = ctypes.c_void_p
    this = ctypes.c_void_p(libc.pthread_self())
    if sys.platform == 'darwin':
        libc.pthread_get_stacksize_np.restype = ctypes.c_size_t
        return libc.pthread_get_stacksize_np(this)
    # Larger than `pthread_attr_t` anywhere.
    attributes, start, size = ctypes.create_string_buffer(256), ctypes.c_void_p(), ctypes.c_size_t()
    # Python can't tell whether this is the thread that the process started with, which has the stack that the kernel
    # made. After a fork, it calls the only thread the main one, but that has the stack of the thread that forked.
    if not libc.pthread_getattr_np(this, attributes):
        libc.pthread_attr_getstack(attributes, ctypes.byref(start), ctypes.byref(size))
        libc.pthread_attr_destroy(attributes)
        if size.value >= STACK:
            return size.value
        libc.getauxval.argtypes, libc.getauxval.restype = [ctypes.c_ulong], ctypes.c_ulong
        # The kernel puts these bytes right where its stack begins, and nothing else within 128 MB of them.
        if abs(libc.getauxval(AT_RANDOM) - (start.value or 0) - size.value) >= 64 << 20:
            return size.value
    # It is that thread. glibc needs /proc to tell its size, and musl tells how much of it has been used so far.
    import resource
    limit, _ = resource.getrlimit(resource.RLIMIT_STACK)
    return STACK if limit == resource.RLIM_INFINITY else limit


class Refused(Unsure):
    """The library leaves this to upstream's code."""


def check_cpu() -> None:
    """An instruction that the processor doesn't have would end the whole program.

    :raises: OSError
    """
    if sys.platform != 'linux' or platform.machine() != 'x86_64':
        return
    # The first processor's entry is at the start.
    with open('/proc/cpuinfo', 'rb', buffering=0) as f:
        text = f.read(1 << 13).decode('ascii', 'replace')
    flags = set(text.partition('\nflags')[2].partition('\n')[0].split())
    if CPU_NEEDS - flags:
        raise OSError(f'the processor lacks {", ".join(sorted(CPU_NEEDS - flags))}')


def load(path: str = os.path.join(os.path.dirname(os.path.abspath(__file__)), NAME)):
    """:raises: OSError"""
    check_cpu()
    library = ctypes.CDLL(path)
    handle, text, size, out = ctypes.c_uint64, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p
    for name, result, arguments in (
        ('bloody_version', ctypes.c_uint32, []),
        ('bloody_open', handle, [text, size]),
        ('bloody_close', None, [handle]),
        ('bloody_line', ctypes.c_int64, [handle, text, size, out, size]),
        ('bloody_files', ctypes.c_int64, [handle, text, size, ctypes.c_uint32, out, size]),
        ('bloody_hits', ctypes.c_int64, [handle, text, size, text, size, out, size]),
        ('bloody_look', ctypes.c_int64, [handle, text, size, out, size]),
        ('bloody_rest', ctypes.c_int64, [handle, out, size]),
        ('blood_last_trap_code', ctypes.c_int32, []),
        ('blood_last_trap_msg', text, []),
        ('blood_thread_leave', None, []),
    ):
        function = getattr(library, name)
        function.restype = result
        function.argtypes = arguments
    if library.bloody_version() != VERSION:
        raise OSError(f'{path} belongs to another version of bloody-secrets')
    return library


class Session:
    """One scanner. Used by one thread at a time."""

    def __init__(self, library, config: bytes) -> None:
        self.library = library
        self.handle = 0
        enter(library)
        # After a trap, or anything else that must not happen, the handle is of no more use.
        self.failed = False
        self.handle = library.bloody_open(config, len(config))
        if not self.handle:
            self.check_trap()
            raise Refused("settings")
        self.buffer = ctypes.create_string_buffer(SIZE)

    def __del__(self, entered=ENTERED, get_ident=threading.get_ident) -> None:
        if self.handle:
            self.library.bloody_close(self.handle)
            # Any thread can be the last to hold a session, also one whose `Guest` is gone, or that never had one.
            if get_ident() not in entered:
                self.library.blood_thread_leave()

    def check_trap(self) -> None:
        if self.library.blood_last_trap_code():
            message = (self.library.blood_last_trap_msg() or b'').decode('utf-8', 'replace')
            raise NativeError(f'the native library of bloody-secrets failed: {message}')

    def ask(self, function, *arguments) -> bytes:
        """:raises: Refused"""
        enter(self.library)
        size = function(self.handle, *arguments, self.buffer, SIZE)
        if 0 < size <= SIZE:
            return ctypes.string_at(self.buffer, size)
        if size > SIZE:
            buffer = ctypes.create_string_buffer(size)
            if self.library.bloody_rest(self.handle, buffer, size) == size:
                return ctypes.string_at(buffer, size)
        if size == -2:
            raise Refused("not sure")
        self.failed = True
        self.check_trap()
        raise NativeError(f'the native library of bloody-secrets gave no answer ({size})')


class Scanner:
    """The sessions for one configuration. A thread takes one, or makes one if none is free."""

    def __init__(self, library, config: bytes) -> None:
        self.library = library
        self.config = config
        self.free = []

    def take(self) -> Session:
        """:raises: Refused"""
        try:
            return self.free.pop()
        except IndexError:
            return Session(self.library, self.config)

    def run(self, function, *arguments) -> bytes:
        """:raises: Refused"""
        session = self.take()
        try:
            return session.ask(function, *arguments)
        finally:
            self.give_back(session)

    def give_back(self, session: Session) -> None:
        if not session.failed:
            self.free.append(session)
