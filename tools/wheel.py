#!/usr/bin/env python3
"""Builds the Python package for the machine it runs on: `tools/wheel.py [--musl] [--out dist]`.

The wheel holds upstream's own Python code at the pinned commit, our package `bloody_secrets`, the scanner as a
library, and the native commands. It fits every Python from 3.8 on. Needs `tools/setup.sh`, and on Linux Debian's
`musl-dev`: the commands are static there, so that one build of them runs with any C library.
"""
import argparse
import base64
import hashlib
import io
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

from refenv import BLOOD
from refenv import CACHE
from refenv import REF
from refenv import REF_SHA
from refenv import ROOT

WORK = ROOT / 'build' / 'wheel'
CC = os.environ.get('BLOOD_CC', 'clang' if sys.platform == 'darwin' else 'clang-19')
CPU = {'arm64': 'aarch64'}.get(platform.machine(), platform.machine())
GLIBC = (2, 17)
MACOS = '11.0'
# Linking with an old glibc is what makes the library run on old systems. Debian 10 has 2.28, and in a library that
# uses no newer function than ours, that asks for no more than 2.17.
DEBIAN = 'https://archive.debian.org/debian/pool/main/g/glibc'
PACKAGES = {
    'x86_64': {
        'libc6_2.28-10+deb10u1_amd64.deb': '0ee0f0bfcd7b59ffda1dbc76ef58fa79512913204f2a336206467bfbf45bc69f',
        'libc6-dev_2.28-10+deb10u1_amd64.deb': '76b8413920d91a9a4289f99839933d0d30095e0ec12b05bb4f1a7f27e5ef4a55',
    },
    'aarch64': {
        'libc6_2.28-10+deb10u1_arm64.deb': '09f5e92b1527cdc06b757499bb4d97ddf1b064fc3d163f978e5de18b131cd330',
        'libc6-dev_2.28-10+deb10u1_arm64.deb': '04097716018288cef8b82339faa1a9847838b89f39574b5b169f4657da8bf269',
    },
}
PROGRAMS = {'detect-secrets': 'detect_secrets.installed.main', 'detect-secrets-hook': 'detect_secrets.installed_hook.main'}
EXPORTS = '{ global: bloody_*; blood_last_trap_code; blood_last_trap_msg; blood_thread_leave; local: *; };\n'
# Runs before anything else of the package. Apache 2.0 wants the change to be marked.
FIRST_LINES = '''\
# Changed by bloody-secrets: these lines were added. They load the native scanner.
from bloody_secrets import _hook
_hook.install(__path__)
del _hook
'''


def run(*command, **more) -> None:
    subprocess.run([str(part) for part in command], cwd=ROOT, check=True, stdout=subprocess.DEVNULL, **more)


def build(entry: str, out: Path, cpu: str, *options, **env) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    # BLOOD_NO_RELR: otherwise glibc 2.36 is needed.
    env = {'BLOOD_CC': CC, 'BLOOD_CPU': cpu, 'BLOOD_NO_RELR': '1', **os.environ, **env}
    run(BLOOD, 'build', entry, '-o', out, *options, env=env)


def fetch_glibc() -> Path:
    """The folder with the old glibc. Nothing in it is installed or run."""
    root = CACHE / f'glibc-2.28-{CPU}'
    if root.exists():
        return root
    fresh = CACHE / f'glibc-{os.getpid()}'
    for name, expected in PACKAGES[CPU].items():
        with urllib.request.urlopen(f'{DEBIAN}/{name}', timeout=60) as reply:
            package = reply.read()
        if hashlib.sha256(package).hexdigest() != expected:
            sys.exit(f'{name} is not the file that tools/wheel.py expects')
        unpack(package, fresh)
    fresh.rename(root)
    return root


def unpack(package: bytes, root: Path) -> None:
    """Unpacks the libraries of a Debian package: an `ar` archive with a tar file."""
    at = 8
    while not package[at:].startswith(b'data.tar'):
        size = int(package[at + 48:at + 58])
        at += 60 + size + size % 2
    data = io.BytesIO(package[at + 60:at + 60 + int(package[at + 48:at + 58])])
    with tarfile.open(fileobj=data) as tar:
        for member in tar:
            path = root / member.name
            if f'/{CPU}-linux-gnu/' not in member.name or path.suffix not in ('.o', '.a') and '.so' not in path.name:
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            if member.issym():
                # Absolute links would lead to this system's libraries.
                target = member.linkname
                path.symlink_to(os.path.relpath(root / target[1:], path.parent) if target[0] == '/' else target)
            elif member.isfile():
                path.write_bytes(tar.extractfile(member).read())


def make_linker(root: Path) -> str:
    """A linker that takes the C library from `root`. It may only add flags: we ship nothing written in C."""
    gcc = subprocess.run([CC, '--print-libgcc-file-name'], check=True, capture_output=True, text=True).stdout
    flags = [
        f'--sysroot={root}', f'--gcc-install-dir={Path(gcc).parent}', '-static-libgcc',
        # Parts of the C library itself since 2.34.
        '-Wl,--push-state,--as-needed', '-lpthread', '-ldl', '-Wl,--pop-state',
    ]
    path = WORK / 'linker.sh'
    quoted = ' '.join(f"'{flag}'" for flag in flags)
    path.write_text(f'#!/bin/sh\ncase " $* " in\n*" -c "*|*" --version "*) exec {CC} "$@" ;;\nesac\nexec {CC} "$@" {quoted}\n')
    path.chmod(0o755)
    return str(path)


def build_programs(out: Path) -> None:
    """The commands. They are for any CPU since 2009, which costs them little."""
    for name, entry in PROGRAMS.items():
        build(entry, out / name, 'x86-64-v2' if CPU == 'x86_64' else 'generic', '--target', f'{CPU}-unknown-linux-musl')
        headers = subprocess.run(['readelf', '-lW', str(out / name)], check=True, capture_output=True, text=True).stdout
        if 'INTERP' in headers or 'LOAD' not in headers:
            sys.exit(f'{name} is not static')


# The library runs in other people's processes, so bloody_secrets checks the CPU before it loads it.
FAST = 'x86-64-v3' if CPU == 'x86_64' else 'generic'


def build_glibc(out: Path) -> str:
    library = out / 'libbloody.so'
    build('detect_secrets.api', library, FAST, '--emit', 'cdylib', BLOOD_CC=make_linker(fetch_glibc()))
    check_glibc(library)
    build_programs(out)
    return f'manylinux_{GLIBC[0]}_{GLIBC[1]}_{CPU}.manylinux2014_{CPU}'


def check_glibc(file: Path) -> None:
    text = subprocess.run(['objdump', '-T', str(file)], check=True, capture_output=True, text=True).stdout
    for line in text.splitlines():
        found = re.search(r'GLIBC_(\d+)\.(\d+)', line)
        if 'GLIBC_PRIVATE' in line or found and (int(found[1]), int(found[2])) > GLIBC:
            sys.exit(f'{file.name} needs a newer glibc: {line}')


def build_musl(out: Path) -> str:
    target = f'{CPU}-unknown-linux-musl'
    # Blood can't make a shared library for musl, but everything that belongs into one.
    archive = WORK / 'libbloody.a'
    build('detect_secrets.api', archive, FAST, '--emit', 'staticlib', '--target', target)
    exports = WORK / 'exports'
    exports.write_text(EXPORTS)
    musl = Path(f'/usr/lib/{CPU}-linux-musl')
    # Under this name, Alpine and Python's tools know it.
    libc = f'libc.musl-{CPU}.so.1'
    (WORK / libc).symlink_to(musl / 'libc.so')
    helpers = []
    if CPU == 'aarch64':
        # Atomic operations for any CPU. Those for newer ones ask glibc which CPU it is, under a name that musl only
        # has since 1.2.6. So they are told that it is an old one.
        script = WORK / 'atomics.ld'
        script.write_text('SECTIONS { .old_cpu : { __aarch64_have_lse_atomics = .; BYTE(0) } } INSERT AFTER .data;\n')
        found = subprocess.run([CC, '--print-libgcc-file-name'], check=True, capture_output=True, text=True).stdout
        atomics = WORK / 'atomics.a'
        shutil.copy(found.strip(), atomics)
        # The part that asks.
        run('ar', 'd', atomics, 'lse-init.o')
        helpers = [f'-Wl,-T,{script}', atomics]
    run(
        CC, f'--target={target}', '-nostdlib', '-shared', '-o', out / 'libbloody.so', musl / 'crti.o',
        '-Wl,--whole-archive', archive, '-Wl,--no-whole-archive', *helpers, f'-L{WORK}', f'-l:{libc}', musl / 'crtn.o',
        '-Wl,--gc-sections,--build-id=none,-z,relro,-z,now,-z,noexecstack,--no-undefined,-s,-soname,libbloody.so',
        f'-Wl,--version-script={exports}',
    )
    build_programs(out)
    return f'musllinux_1_2_{CPU}'


def build_macos(out: Path) -> str:
    build('detect_secrets.api', out / 'libbloody.dylib', '', '--emit', 'cdylib', MACOSX_DEPLOYMENT_TARGET=MACOS)
    for name, entry in PROGRAMS.items():
        build(entry, out / name, '', MACOSX_DEPLOYMENT_TARGET=MACOS)
    machine = platform.machine()
    for file in out.iterdir():
        text = subprocess.run(['otool', '-l', str(file)], check=True, capture_output=True, text=True).stdout
        needs = re.search(r'minos (\S+)', text)
        if not needs or tuple(map(int, needs[1].split('.'))) > tuple(map(int, MACOS.split('.'))):
            sys.exit(f'{file.name} needs macOS {needs and needs[1]}')
    return f'macosx_{MACOS.replace(".", "_")}_{machine}'


def read_version() -> str:
    return re.search(r'^    version: "(.+)"$', (ROOT / 'package.blood').read_text(), re.M)[1]


def upstream_files() -> dict:
    """Upstream's package at the pinned commit, whatever is checked out."""
    packed = subprocess.run(
        ['git', '-C', str(REF), 'archive', REF_SHA, 'detect_secrets'], check=True, capture_output=True,
    ).stdout
    with tarfile.open(fileobj=io.BytesIO(packed)) as tar:
        files = {member.name: tar.extractfile(member).read() for member in tar if member.isfile()}
    first = 'detect_secrets/__init__.py'
    files[first] = FIRST_LINES.encode() + files[first]
    return files


def metadata(version: str) -> str:
    return f'''\
Metadata-Version: 2.1
Name: bloody-secrets
Version: {version}
Summary: detect-secrets 1.5.0 with a native scanner: the same Python API and commands, only faster
Home-page: https://github.com/FuturixAI-and-Quantum-Works/bloody-secrets
License: MIT AND Apache-2.0
Keywords: secret-management,pre-commit,security,entropy-checks,detect-secrets
Classifier: Development Status :: 4 - Beta
Classifier: Environment :: Console
Classifier: Intended Audience :: Developers
Classifier: License :: OSI Approved :: MIT License
Classifier: License :: OSI Approved :: Apache Software License
Classifier: Programming Language :: Python :: 3
Classifier: Topic :: Security
Classifier: Topic :: Software Development
Classifier: Typing :: Typed
Requires-Python: >=3.8
Description-Content-Type: text/markdown
Requires-Dist: pyyaml
Requires-Dist: requests
Provides-Extra: word_list
Requires-Dist: pyahocorasick; extra == "word_list"
Provides-Extra: gibberish
Requires-Dist: gibberish-detector; extra == "gibberish"

{(ROOT / 'python/README.md').read_text()}'''


def pack(out: Path, native: Path, tag: str) -> Path:
    version = read_version()
    info, data = f'bloody_secrets-{version}.dist-info', f'bloody_secrets-{version}.data'
    files = upstream_files()
    for path in sorted((ROOT / 'python/bloody_secrets').glob('*.py')):
        files[f'bloody_secrets/{path.name}'] = path.read_bytes()
    files['bloody_secrets/_helper.py'] = (ROOT / 'src/python/helper.py').read_bytes()
    files['bloody_secrets/_version.py'] = f"__version__ = '{version}'\n".encode()
    files['bloody_secrets/py.typed'] = b''
    for path in native.iterdir():
        place = f'{data}/scripts' if path.name in PROGRAMS else 'bloody_secrets'
        files[f'{place}/{path.name}'] = path.read_bytes()
    toolchain = re.search(r'toolchain: "(.+)"', (ROOT / 'package.blood').read_text())[1]
    blood = Path.home() / f'.blood/toolchains/v{toolchain}'
    for folder, paths in (
        ('', [ROOT / 'LICENSE', ROOT / 'THIRD-PARTY-NOTICES.md']),
        ('licenses/', sorted((ROOT / 'licenses').glob('*.txt'))),
        ('licenses/blood/', [blood / 'LICENSE', blood / 'THIRD-PARTY-NOTICES.md']),
    ):
        for path in paths:
            files[f'{info}/licenses/{folder}{path.name}'] = path.read_bytes()
    files[f'{info}/METADATA'] = metadata(version).encode()
    tags = ''.join(f'Tag: py3-none-{part}\n' for part in tag.split('.'))
    files[f'{info}/WHEEL'] = f'Wheel-Version: 1.0\nGenerator: tools/wheel.py\nRoot-Is-Purelib: false\n{tags}'.encode()
    record = ''.join(
        f'{name},sha256={base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=").decode()},{len(content)}\n'
        for name, content in files.items()
    )
    files[f'{info}/RECORD'] = f'{record}{info}/RECORD,,\n'.encode()

    out.mkdir(parents=True, exist_ok=True)
    path = out / f'bloody_secrets-{version}-py3-none-{tag}.whl'
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as wheel:
        for name, content in files.items():
            # The same input gives the same file.
            entry = zipfile.ZipInfo(name, (2020, 1, 1, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.external_attr = (0o100755 if '.data/scripts/' in name else 0o100644) << 16
            wheel.writestr(entry, content)
    return path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--musl', action='store_true', help='for Alpine and other systems with musl')
    parser.add_argument('--out', type=Path, default=ROOT / 'dist')
    args = parser.parse_args()
    if sys.platform not in ('linux', 'darwin') or CPU not in ('x86_64', 'aarch64'):
        sys.exit(f'no wheel for {platform.system()} {platform.machine()}')
    shutil.rmtree(WORK, ignore_errors=True)
    native = WORK / 'native'
    native.mkdir(parents=True)
    make = build_macos if sys.platform == 'darwin' else build_musl if args.musl else build_glibc
    path = pack(args.out.resolve(), native, make(native))
    print(f'{path} ({path.stat().st_size / 1e6:.1f} MB)')


if __name__ == '__main__':
    main()
