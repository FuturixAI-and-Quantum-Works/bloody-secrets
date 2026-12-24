#!/usr/bin/env python3
"""Check that everything we ship is made of Blood and Python: no C, no other compiled language, no binaries.

It looks at every file of the repository that git doesn't ignore, so that nothing can be compiled or linked into
a program, the library or the wheel. The C library itself comes from the system or from Debian (`tools/wheel.py`).
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Sources of compiled languages, and what compilers make of them.
KINDS = {
    '.c', '.h', '.cc', '.cpp', '.cxx', '.c++', '.hh', '.hpp', '.hxx', '.inc', '.m', '.mm', '.s', '.asm', '.i', '.ii',
    '.ll', '.bc', '.o', '.obj', '.a', '.so', '.dylib', '.dll', '.lib', '.exe', '.rs', '.go', '.zig', '.pyx', '.pxd',
    '.f', '.f90', '.swift', '.cu',
}
MAGIC = (b'\x7fELF', b'!<arch>\n', b'\xcf\xfa\xed\xfe', b'\xca\xfe\xba\xbe', b'BC\xc0\xde', b'MZ')
# How C would get in without a file of its own.
HIDDEN = {
    'has C in it': r'^[^\n]*#[ \t]*include[ \t]*[<"][\w./]+[>"]',
    'compiles C': r'''(?<![\w-])-x[ ,'"=]*(c|c\+\+|assembler\S*|objective-c)(?![\w+-])''',
}
FFI = r'\b(c_sources|include_dirs|c_flags|libs|lib_dirs|frameworks|ld_flags)\s*:'


def problems(name: str, content: bytes):
    if Path(name).suffix.lower() in KINDS or '.so.' in name:
        yield 'is a source or product of a compiled language other than Blood'
    if content.startswith(MAGIC):
        yield 'is a binary'
    text = content.decode('utf-8', 'replace')
    if not name.startswith(('src/', 'python/', 'tools/')) and '/' in name or name == 'tools/no_c_gate.py':
        return
    for what, pattern in HIDDEN.items():
        found = re.search(pattern, text, re.M)
        if found:
            yield f'{what}: {found[0].strip()[:80]}'
    if name.endswith('.blood') and re.search(FFI, re.sub(r'//.*', '', text)) and (name == 'package.blood' or 'Link {' in text):
        yield 'links something besides Blood'


def main() -> int:
    listed = subprocess.run(
        ['git', 'ls-files', '-z', '--cached', '--others', '--exclude-standard'], cwd=ROOT, check=True, capture_output=True,
    ).stdout.decode().split('\0')
    names, bad = sorted({name for name in listed if (ROOT / name).is_file()}), 0
    for name in names:
        for problem in problems(name, (ROOT / name).read_bytes()):
            bad += 1
            print(f'{name}: {problem}')
    print(f'no C: {bad} wrong in {len(names)} files')
    return 1 if bad or not names else 0


if __name__ == '__main__':
    sys.exit(main())
