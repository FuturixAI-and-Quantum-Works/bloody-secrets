#!/usr/bin/env python3
"""Check that only the files in `CALLERS` call the C library or start processes by themselves.

Elsewhere `std.os.Libc` and `std.sys.ProcSys` may only be handed on in `needs`, or provided by a test. The code that scans may
not even do that, so it has no way to reach them.

One C function is an exception: `log`, in a service of its own, declared in `src/maclog.blood`. Only the two files in
`LOG_CALLERS` call it, and only on macOS.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CALLERS = {
    # Who owns a file.
    'src/engine/git_stat.blood',
    # Listing directories without new memory for each one.
    'src/engine/read_dir.blood',
    # The Python that runs custom plugins and filters, and the pipes to it.
    'src/python/process.blood',
}
LOG_FILE = 'src/maclog.blood'
LOG_DECLARED = 'pub shareable extern service MathSys { fn log(x: f64) -> f64 = "log"; }'
LOG_CALLERS = {
    # The entropy of a string.
    'src/detect/entropy.blood',
    # The gibberish model.
    'src/filters/gibberish.blood',
}
LOG_CALL = r'if std\.os\.macos\(\) \{ (?:return )?detect_secrets\.maclog\.MathSys\.log\(x\) \}'
LOG_ROOTS = r'src/(main|extras|pre_commit_hook|extras_hook|installed|installed_hook|\w+_probe)\.blood|src/.*_tests\.blood'
# The one file whose exports the Python package calls. Like a program, it says which `log` scanning gets.
LOG_EXPORTS = 'src/api/api.blood'
# What the Python package calls. It may export functions under this prefix, and still call none of C's.
EXPORTS = 'src/api/'
PREFIX = 'bloody_'
# Python code in text constants, which a search for calls would misread.
TEXTS = 'src/python/sources.blood'
SERVICE = r'\b(Libc|ProcSys)\b'
WITHOUT = (
    'src/model/', 'src/detect/', 'src/filters/', 'src/transform/', 'src/state/',
    'src/engine/engine.blood', 'src/engine/pool.blood', 'src/engine/decode.blood', 'src/engine/log.blood',
)


def needing_libc() -> set:
    """Every function of `std` that needs one of the two, from the toolchain's own list."""
    version = re.search(r'toolchain: "(.*?)"', (ROOT / 'package.blood').read_text())[1]
    listing = Path.home() / f'.blood/toolchains/v{version}/share/skill/std.sig'
    names = set()
    for line in listing.read_text().splitlines():
        found = re.match(r'fn (std\.[\w.#]+)', line)
        if found and re.search(r'needs \{[^}]*\bstd\.(os\.Libc|sys\.ProcSys)\b', line):
            names.add(found[1])
    if 'std.os.lstat' not in names:
        sys.exit(f'{listing} no longer lists std.os.lstat; fix this check')
    return names


def problems(name: str, text: str, banned: set):
    if name in CALLERS:
        return
    if name == TEXTS:
        rest = re.sub(r'^const \w+: str = "(?:[^"\\$]|\\.|\$\$)*"$', '', text, flags=re.M)
        if re.sub(r'^(///.*|namespace .*)$', '', rest, flags=re.M).strip():
            yield 'holds more than text constants'
        return
    code = re.sub(r'//.*', '', text)
    if name == LOG_FILE:
        if ' '.join(code.split()) != f'namespace detect_secrets.maclog {LOG_DECLARED}':
            yield 'declares something other than `log`'
        return
    if name.startswith(WITHOUT) and re.search(SERVICE, code):
        yield 'mentions Libc or ProcSys, but scanning must not need them'
    body = re.sub(r'\bneeds\s*\{[^}]*\}', '', code)
    if name.endswith('_tests.blood'):
        body = re.sub(r'\bprovide\s*\{[^}]*\}', '', body)
    log = re.sub(r'\bprovide\s*\{[^}]*\}', '', body) if name == LOG_EXPORTS or re.fullmatch(LOG_ROOTS, name) else body
    if name in LOG_CALLERS:
        log, calls = re.subn(LOG_CALL, '', log)
        if calls != 1:
            yield f'calls `log` of the system in {calls} places, not one'
    if re.search(r'\b(MathSys|maclog)\b', log):
        yield 'uses `log` of the system outside `needs`'
    if re.search(SERVICE, body):
        yield 'uses Libc or ProcSys outside `needs`'
    if name.startswith(EXPORTS):
        body = re.sub(rf'@export\("{PREFIX}\w+"\)', '', body)
    if re.search(r'\bextern\s+service\b|@export|@c_fn', body):
        yield 'declares C functions'
    for word in sorted(set(re.findall(r'\bstd\.[\w.#]+', body)) & banned):
        yield f'calls {word}, which needs Libc or ProcSys'
    # The same functions, called on a value.
    methods = {word.rpartition('.')[2] for word in banned if re.match(r'std\.os\.\w*Fd\.', word)}
    methods.discard('close')  # Channels have one too, and closing tells nothing.
    for word in sorted(set(re.findall(r'\.(\w+)\(', re.sub(r'\b(std|detect_secrets)\.[\w.]+', '', body))) & methods):
        yield f'calls .{word}(), which needs Libc on a file descriptor'


def main() -> int:
    if re.findall(r'\bffi:.*|\bsymbols\b', re.sub(r'//.*', '', (ROOT / 'package.blood').read_text())) != [
        f'ffi: Ffi {{ symbols: ["log", "{PREFIX}*"] }}',
    ]:
        print(f'package.blood: lists C symbols other than `log` and {PREFIX}*')
        return 1
    banned, bad, files = needing_libc(), 0, sorted((ROOT / 'src').rglob('*.blood'))
    for path in files:
        name = path.relative_to(ROOT).as_posix()
        for problem in problems(name, path.read_text(), banned):
            bad += 1
            print(f'{name}: {problem}')
    print(f'libc: {bad} wrong in {len(files)} files')
    return bad != 0


if __name__ == '__main__':
    sys.exit(main())
