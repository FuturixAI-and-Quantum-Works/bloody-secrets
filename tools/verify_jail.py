#!/usr/bin/env python3
"""Run a program that can reach nothing on the network but one TCP port.

    tools/verify_jail.py PORT PROGRAM [ARG...]
    tools/verify_jail.py --test

The kernel enforces it, for the program and everything it starts, and it can't be undone. Landlock
refuses every TCP connection to another port. A seccomp filter refuses every socket that isn't plain
TCP: no UDP, so no DNS, and no Unix sockets, so no local resolver either. If the kernel can't do both,
the program isn't started. Needs no privileges.
"""
import ctypes
import os
import platform
import socket
import struct
import subprocess
import sys

LANDLOCK_CREATE, LANDLOCK_ADD, LANDLOCK_RESTRICT = 444, 445, 446
BIND_TCP, CONNECT_TCP = 1, 2
NO_NEW_PRIVS, SET_SECCOMP, FILTER = 38, 22, 2
ALLOW, REFUSE = 0x7fff0000, 0x00050000 | 13
ARCH = {'x86_64': (0xc000003e, 41), 'aarch64': (0xc00000b7, 198)}
IO_URING_SETUP = 425
LIBC = ctypes.CDLL(None, use_errno=True)


def call(result: int, what: str) -> int:
    if result < 0:
        sys.exit(f'verify_jail: {what}: {os.strerror(ctypes.get_errno())}')
    return result


def allow_only(port: int) -> None:
    if call(LIBC.syscall(LANDLOCK_CREATE, None, 0, 1), 'no Landlock') < 4:
        sys.exit('verify_jail: this kernel cannot restrict TCP')
    rules = struct.pack('QQ', 0, BIND_TCP | CONNECT_TCP)
    handle = call(LIBC.syscall(LANDLOCK_CREATE, rules, len(rules), 0), 'landlock_create_ruleset')
    rule = struct.pack('QQ', CONNECT_TCP, port)
    call(LIBC.syscall(LANDLOCK_ADD, handle, 2, rule, 0), 'landlock_add_rule')
    call(LIBC.prctl(NO_NEW_PRIVS, 1, 0, 0, 0), 'no_new_privs')
    call(LIBC.syscall(LANDLOCK_RESTRICT, handle, 0), 'landlock_restrict_self')
    os.close(handle)

    arch, sys_socket = ARCH[platform.machine()]
    load, equal, mask, end = 0x20, 0x15, 0x54, 0x06
    # Offsets in `struct seccomp_data`: 0 the call, 4 the architecture, 16 + 8n argument n.
    program = [
        (load, 0, 0, 4), (equal, 1, 0, arch), (end, 0, 0, REFUSE),
        (load, 0, 0, 0), (equal, 11, 0, IO_URING_SETUP), (equal, 1, 0, sys_socket), (end, 0, 0, ALLOW),
        (load, 0, 0, 16), (equal, 1, 0, socket.AF_INET), (equal, 0, 6, socket.AF_INET6),
        (load, 0, 0, 24), (mask, 0, 0, 0xf), (equal, 0, 3, socket.SOCK_STREAM),
        (load, 0, 0, 32), (equal, 2, 0, 0), (equal, 1, 0, socket.IPPROTO_TCP), (end, 0, 0, REFUSE), (end, 0, 0, ALLOW),
    ]
    code = ctypes.create_string_buffer(b''.join(struct.pack('HBBI', *line) for line in program))
    call(LIBC.prctl(SET_SECCOMP, FILTER, struct.pack('HP', len(program), ctypes.addressof(code)), 0, 0), 'seccomp')


PROBE = '''
import socket, sys
def attempt(name, action):
    try:
        action()
        print(name, 'open')
    except OSError as error:
        print(name, type(error).__name__)
allowed, other = map(int, sys.argv[1:])
attempt('allowed', lambda: socket.create_connection(('127.0.0.1', allowed)))
attempt('other', lambda: socket.create_connection(('127.0.0.1', other)))
attempt('outside', lambda: socket.create_connection(('192.0.2.1', 443), 1))
attempt('udp', lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
attempt('udp6', lambda: socket.socket(socket.AF_INET6, socket.SOCK_DGRAM))
attempt('unix', lambda: socket.socket(socket.AF_UNIX))
attempt('netlink', lambda: socket.socket(socket.AF_NETLINK, socket.SOCK_RAW))
attempt('dccp', lambda: socket.socket(socket.AF_INET, 6))
attempt('netrom', lambda: socket.socket(6, socket.SOCK_STREAM))
attempt('mptcp', lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM, 262))
attempt('dns', lambda: socket.getaddrinfo('localhost.example.test', 443))
'''


def self_test() -> None:
    """Raises unless the jail holds, also for a grandchild and for `curl`."""
    with socket.create_server(('127.0.0.1', 0)) as allowed, socket.create_server(('127.0.0.1', 0)) as other:
        ports = [str(s.getsockname()[1]) for s in (allowed, other)]
        jail = [sys.executable, __file__, ports[0]]
        out = subprocess.run([*jail, 'sh', '-c', '"$0" -c "$1" "$2" "$3"', sys.executable, PROBE, *ports],
                             capture_output=True, text=True, check=True).stdout
        want = ('allowed open\nother PermissionError\noutside PermissionError\nudp PermissionError\nudp6 PermissionError\n'
                'unix PermissionError\nnetlink PermissionError\ndccp PermissionError\nnetrom PermissionError\n'
                'mptcp PermissionError\ndns gaierror\n')
        assert out == want, f'the jail leaks:\n{out}'
        curl = subprocess.run([*jail, 'curl', '-qs', '-m', '3', f'http://127.0.0.1:{ports[1]}/'], capture_output=True)
        assert curl.returncode == 7, f'curl got out: {curl}'


if __name__ == '__main__':
    if sys.argv[1:] == ['--test']:
        self_test()
        print('the jail holds')
    else:
        allow_only(int(sys.argv[1]))
        os.execvp(sys.argv[2], sys.argv[2:])
