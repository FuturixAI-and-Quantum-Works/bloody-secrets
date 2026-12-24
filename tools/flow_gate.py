#!/usr/bin/env python3
"""Compare whole runs of the scan and hook commands, for the paths `cases.py` leaves out.

    tools/flow_gate.py [--profile plain|extras] [-k TEXT] [--show]

Uses `parity.py`'s comparison: exit status, stdout, stderr and changed files. The files scanned
hold tokens that few filters care about, so a difference points at the command, not at a detector.

`DECLARED` holds runs the port refuses and the original can't answer or answers in a way the port can't.
They run on the port alone, and must exit with NOT_PORTED, write nothing to stdout, leave every file
alone and name the file in one line on stderr.
"""
import argparse
import sys

import parity
from cases import Case

AWS = 'AKIA' + 'IOSFODNN7EXAMPLE'
AWS2 = 'AKIA' + 'Z' * 16
GITHUB = 'ghp_' + 'wWPw5k4aXcaT4fNP0UcnZwJUVFk6LO0pINUx'
HOOK = 'detect-secrets-hook'
START = (
    'git init -q . && git config user.email a@example.com && git config user.name a',
    f"mkdir -p sub && echo \"x = '{AWS}'\" > a.py && echo \"y = '{GITHUB}'\" > sub/b.py && echo ok > clean.py",
    f"echo \"z = '{GITHUB}'  # pragma: allowlist secret\" > allowed.py",
    'git add .',
)
BASE = (*START, '$REF scan -n > b.json', 'git add .', 'git commit -qm x')
EDIT = ("python3 - <<'E'\nimport json\nb = json.load(open('b.json'))\n%s\n"
        "json.dump(b, open('b.json', 'w'), indent=2)\nE\ngit add .")
OLD = EDIT % (
    "b['version'] = '0.14.3'\nb['word_list'] = {'file': None, 'hash': None}\n"
    "b['exclude'] = {'files': 'nothing', 'lines': None}\ndel b['filters_used']\n"
    "b['plugins_used'] = [{'name': 'AWSKeyDetector'}, {'name': 'GitHubTokenDetector'}]")
NEW = EDIT % "b['version'] = '9.0.0'"
UNKNOWN = EDIT % "b['plugins_used'].append({'name': 'NopeDetector'})"
# Python code only a baseline names.
CUSTOM = '''cat > plugin.py <<'E'
import re
from detect_secrets.plugins.base import RegexBasedDetector


class HippoDetector(RegexBasedDetector):
    secret_type = 'Hippo'
    denylist = (re.compile(r'hippo\\w+'),)
E
echo 'def drop(secret): return secret.endswith("mus")' > filter.py
printf 'x = "hippopotamus"\\ny = "hippodrome"\\n' > hippo.py; git add .'''
PLUGIN = EDIT % "b['plugins_used'].append({'name': 'HippoDetector', 'path': 'file://plugin.py'})"
FILTER = EDIT % "b['filters_used'].append({'path': 'file://filter.py::drop'})"
MODULE = EDIT % "b['filters_used'].append({'path': 'somewhere.drop'})"
MOVED = "sed -i '1i # first' a.py"
GONE = 'echo nothing > a.py'
# Repositories for `-C`: one is the root itself, the other is above it.
NESTED = (*START, 'git init -q sub && git -C sub add . && git rm -q --cached sub/b.py')
LINES = f"printf 'one\\ntwo\\n%s\\nfour\\n' \"x = '{AWS}'\" > a.py; git add ."
CRASH = "echo 'a: 2001-99-99' > crash.yaml"
ENDLESS = "echo '&a [*a]' > endless.yaml"
ODD_KEY = "echo 'a: {<<: !x {__line__: 1, __value__: foo, __original_key__: 1.5}}' > odd.yaml"
IMAGE = "cp a.py a.png"
# A key the upgrade keeps, nested deeper than `json.dumps` can go.
DEEP = "sed -i '1s/{/{\"deep\": '$(printf '[%.0s' $(seq 996))$(printf ']%.0s' $(seq 996))',/' b.json; git add ."


# Lines that every kind of filter ignores, in files of every kind.
MANY = (*START, f"""python3 - <<'E'
import os
text = '''x = '{AWS}' + '{AWS}'
password = "$hunter2hunter2"
password = "hunter2hunter2"
y = '{GITHUB}'  # pragma: allowlist secret
# pragma: allowlist nextline secret
token = get_secret("abc")
secret = get_secret("abc")  # pragma: allowlist secret
secret = "12345678-1234-1234-1234-123456789abc"
secret = "ABCDEFGHIJKLMNOP"
api_key = "{{{{ template }}}}"
'''
os.makedirs('files/swagger')
os.makedirs('swagger')
for at in ('', 'files/'):
    for name in ('many.py', 'many.txt', 'many.go', 'swagger/package-lock.json', 'package-lock.json', 'a.png'):
        open(at + name, 'w').write(text)
    open(at + 'many.ini', 'w').write('[a]\\npassword = hunter2hunter2\\nkey = {AWS}\\n    {GITHUB}\\n')
    open(at + 'many.yaml', 'w').write('a: {AWS}\\npassword: $hunter2hunter2\\nb: [x, "{GITHUB}"]\\nc: !!binary QUtJQQ==\\n')
    open(at + 'found.txt', 'w').write("x = '{GITHUB}'\\nok\\n")
    open(at + 'e.py', 'w').close()
    open(at + 'l.py', 'wb').write(b'caf\\xe9\\n')
E""", 'git add .')
INVALID = '$REF scan -n clean.py > b.json; ' + EDIT % (
    "b['filters_used'].insert(1, {'path': 'detect_secrets.filters.heuristic.gone'})\n"
    "b['filters_used'].append({'path': 'detect_secrets.filters.nope.gone'})")
NO_FILTERS = '$REF scan -n clean.py > b.json; ' + EDIT % "b['filters_used'] = []"


# `b.json` has the secrets of `a.py` and `sub/b.py`, and `c.json` has one of them and another.
TWO = (*BASE, f"echo \"w = '{AWS2}'\" > sub/c.py", '$REF scan -n --all-files sub/b.py sub/c.py > c.json')
IN = ("python3 - <<'E'\nimport json\nname, paths = '%s', %r\nb = json.load(open(name))\n"
      "b['filters_used'] += [{'path': p} for p in paths]\njson.dump(b, open(name, 'w'), indent=2)\nE")
IN_SECOND_NONE = "python3 - <<'E'\nimport json\nb = json.load(open('c.json'))\ndel b['filters_used']\njson.dump(b, open('c.json', 'w'))\nE"


def scan(name: str, *args: str, setup=START, **kwargs) -> Case:
    return Case(f'scan/{name}', ('scan', *args), tree='empty', setup=setup, **kwargs)


def audit(name: str, *args: str, **kwargs) -> Case:
    return Case(f'audit/{name}', ('audit', *args), tree='empty', **kwargs)


def audit_with(name: str, before: tuple, *args: str, **kwargs) -> Case:
    return Case(f'audit/{name}', (*before, 'audit', *args), tree='empty', **kwargs)


def hook(name: str, *args: str, setup=BASE, **kwargs) -> Case:
    return Case(f'hook/{name}', args, program=HOOK, tree='empty', setup=setup, **kwargs)


B = ('--baseline', 'b.json')
NON_TEXT = 'detect_secrets.filters.heuristic.is_non_text_file'
ODD_KIND = f"echo 'x = \"{GITHUB}\"' > a.txt; git add ."
CASES = [
    scan('git', '-n'),
    scan('slim', '-n', '--slim'),
    scan('one-file', '-n', 'a.py'),
    scan('clean-file', '-n', 'clean.py'),
    scan('missing-file', '-n', 'nope'),
    scan('no-paths-match', '-n', 'nope', 'nope2'),
    scan('limits', '-n', '--base64-limit', '5', '--hex-limit', '2.5', 'a.py'),
    scan('zero-limit', '-n', '--base64-limit', '0', 'a.py'),
    # One pass over a long line, not one from each place in it.
    scan('exclude-long-line', '-n', '--exclude-lines', '.*[.]md$', '--exclude-secrets', '.*foo.*', 'long.py',
         setup=(*START, f"python3 -c \"print('x' * 50000 + ' = \\'{AWS}\\'')\" > long.py")),
    scan('custom-empty-word-list', '-n', '-p', 'plugin.py', '--word-list', 'words.txt', 'hippo.py',
         setup=(*START, CUSTOM, 'echo > words.txt')),
    scan('disabled', '-n', '--disable-plugin', 'AWSKeyDetector', '--disable-plugin', 'KeywordDetector'),
    scan('list-plugins', '--list-all-plugins', '--disable-plugin', 'AWSKeyDetector'),
    scan('list-plugins-of-baseline', '--list-all-plugins', *B, setup=(*BASE, OLD)),
    scan('force-plugins', '-n', *B, '--force-use-all-plugins', setup=(*BASE, OLD)),
    scan('update-unchanged', '-n', *B, setup=BASE),
    scan('update-moved', '-n', *B, setup=(*BASE, MOVED)),
    scan('update-gone', '-n', *B, setup=(*BASE, GONE)),
    scan('update-old', '-n', *B, setup=(*BASE, OLD)),
    scan('update-new', '-n', *B, setup=(*BASE, NEW)),
    scan('update-slim', '-n', '--slim', *B, setup=BASE),
    scan('update-keeps-mode', '-n', *B, setup=(*BASE, 'mv b.json real.json; ln -s real.json b.json')),
    scan('update-labelled', '-n', *B, setup=(*BASE, EDIT % "b['results']['sub/b.py'][0]['is_secret'] = False")),
    scan('empty-baseline-file', '-n', *B, setup=(*START, ': > b.json')),
    scan('bad-exclude-lines', '-n', '--exclude-lines', '('),
    scan('keyword-runs-on', '-n', 'k.py', setup=(*START, "printf '%s\\n' \"dbPassW='4Z'\" \"passw='4Z'\" > k.py")),
    scan('unknown-plugin', '-n', *B, 'clean.py', setup=(*BASE, UNKNOWN)),
    scan('unknown-plugin-nothing-to-scan', '-n', *B, 'nope', setup=(*BASE, UNKNOWN)),
    scan('unknown-plugin-allowlisted', '-n', '--only-allowlisted', *B, 'nope', setup=(*BASE, UNKNOWN)),
    scan('no-plugins-in-baseline', '-n', *B, setup=(*BASE, EDIT % "b['plugins_used'] = []")),
    scan('unverifiable', 'sub/b.py'),
    scan('unverifiable-clean', 'clean.py'),
    scan('only-verified-unverifiable', '--only-verified', 'sub/b.py'),
    scan('verifiable', 'a.py'),
    scan('string', '-n', '--string', AWS),
    scan('string-clean', '-n', '--string', 'hello'),
    scan('string-empty', '-n', '--string', '', 'a.py'),
    scan('string-unverifiable', '--disable-plugin', 'KeywordDetector', '--string', GITHUB),
    scan('string-only-verified', '--only-verified', '--string', GITHUB),
    scan('string-stdin', '-n', '--string', stdin=f'{GITHUB}\r\nmore\n'),
    scan('string-stdin-empty', '-n', '--string'),
    scan('string-stdin-blank', '-n', '--string', stdin='\nmore\n'),
    scan('string-allowlisted', '-n', '--string', f'{AWS} # pragma: allowlist secret'),
    scan('string-over-list', '-n', '--string', AWS, '--only-allowlisted'),
    scan('allowlisted', '-n', '--only-allowlisted'),
    scan('allowlisted-one', '-n', '--only-allowlisted', 'allowed.py'),
    scan('allowlisted-none', '-n', '--only-allowlisted', 'clean.py'),
    scan('allowlisted-empty-file', '-n', '--only-allowlisted', 'e.py', setup=(*START, ': > e.py; git add .')),
    scan('allowlisted-slim', '-n', '--only-allowlisted', '--slim'),
    scan('allowlisted-baseline', '-n', '--only-allowlisted', *B, setup=BASE),
    scan('allowlisted-unread', '-n', '--only-allowlisted', 'nope'),
    scan('allowlisted-latin1', '-n', '--only-allowlisted', '--all-files', 'l.py',
         setup=(*START, r"printf 'caf\\351\\n' > l.py")),
    scan('allowlisted-previous-line', '-n', '--only-allowlisted', 'p.py',
         setup=(*START, f"printf '# pragma: allowlist nextline secret\\n%s\\n' \"x = '{GITHUB}'\" > p.py")),
    scan('allowlisted-only-verified', '--only-verified', '--only-allowlisted', 'allowed.py', 'clean.py'),
    scan('allowlisted-unverified', '--only-allowlisted', 'allowed.py', 'clean.py'),
    scan('allowlisted-crash', '-n', '--only-allowlisted', 'allowed.py', 'crash.yaml', setup=(*START, CRASH)),
    scan('allowlisted-bad-pattern', '-n', '--only-allowlisted', '--exclude-lines', '(', 'nope'),
    scan('string-bad-pattern', '-n', '--exclude-secrets', '(', '--string', 'hello'),
    scan('later-line', '-n', setup=(*START, LINES)),
    scan('dot-slash', '-n', './a.py'),
    scan('dot-slash-two', '-n', './a.py', './sub/b.py'),
    scan('crash', '-n', 'crash.yaml', setup=(*START, CRASH)),
    scan('crash-among-others', '-n', '--all-files', setup=(*START, CRASH)),
    scan('crash-keeps-baseline', '-n', '--all-files', *B, setup=(*BASE, CRASH)),
    scan('non-text', '-n', '--all-files', setup=(*START, IMAGE)),
    scan('non-text-one', '-n', '--disable-filter', NON_TEXT, 'a.png', setup=(*START, IMAGE)),
    # The original's worker processes turn this filter on again.
    scan('non-text-two', '-n', '--disable-filter', NON_TEXT, 'a.png', 'a.py', setup=(*START, IMAGE)),
    *(Case(f'root/{name}', args, tree='empty', setup=setup) for name, args, setup in (
        ('all', ('-C', 'sub', 'scan', '-n', '--all-files'), START),
        ('git', ('-C', 'sub', 'scan', '-n'), NESTED),
        ('inside-repository', ('-C', 'sub', 'scan', '-n'), START),
        ('two', ('-C', 'sub', 'scan', '-n', '--all-files'), (*START, 'cp a.py sub/c.py')),
        ('dot-slash', ('-C', './sub', 'scan', '-n', '--all-files'), (*START, 'cp a.py sub/c.py')),
        ('up', ('-C', 'sub/..', 'scan', '-n', '--all-files', '.'), START),
        ('allowlisted', ('-C', 'sub', 'scan', '-n', '--only-allowlisted', '--all-files'),
         (*START, 'cp allowed.py sub/allowed.py')),
        ('update', ('-C', 'sub', 'scan', '-n', '--all-files', *B),
         (*START, 'cp a.py sub/c.py', '$REF -C sub scan -n --all-files > b.json')),
        ('cores-one', ('-c', '1', 'scan', '-n', '--all-files'), START),
        ('cores-many', ('-c', '7', 'scan', '-n', '--all-files'), START),
        ('cores-zero', ('-c', '0', 'scan', '-n', '--all-files'), START),
        ('cores-negative', ('-c', '-1', 'scan', '-n', '--all-files'), START),
        ('cores-negative-one-file', ('-c', '-1', 'scan', '-n', 'a.py'), START),
        ('cores-negative-allowlisted', ('-c', '-1', 'scan', '-n', '--only-allowlisted'), START),
    )),
    *(Case(f'log/{name}', args, tree='empty', setup=setup, unstable=True, log=log) for name, args, setup, log in (
        ('clean', ('-vv', 'scan', '-n', 'clean.py'), START, ''),
        ('level-one', ('-v', 'scan', '-n', 'many.py'), MANY, ''),
        ('level-two', ('-vv', 'scan', '-n', 'many.py'), MANY, ''),
        ('level-three', ('-vvv', 'scan', '-n', 'many.py'), MANY, ''),
        ('second-look', ('-vv', 'scan', '-n', 'many.txt'), MANY, ''),
        ('found-at-once', ('-vv', 'scan', '-n', 'found.txt'), MANY, ''),
        ('yaml', ('-vv', 'scan', '-n', 'many.yaml'), MANY, ''),
        ('ini', ('-vv', 'scan', '-n', 'many.ini'), MANY, ''),
        ('empty-file', ('-vv', 'scan', '-n', 'e.py'), MANY, ''),
        ('latin1', ('-vv', 'scan', '-n', 'l.py'), MANY, ''),
        ('non-text', ('-v', 'scan', '-n', 'a.png'), MANY, ''),
        ('two-reasons-file', ('-v', 'scan', '-n', 'swagger/package-lock.json'), MANY, ''),
        ('missing-allowed', ('-v', '-C', 'gone', 'scan', '-n', 'a.py'), MANY, ''),
        ('all', ('-vv', '-c', '1', 'scan', '-n', '--all-files', 'files'), MANY, 'files'),
        ('all-parallel', ('-vv', 'scan', '-n', '--all-files', 'files'), MANY, 'lines'),
        ('git', ('-vv', '-c', '1', 'scan', '-n'), MANY, 'files'),
        ('root', ('-vv', '-c', '1', '-C', 'files', 'scan', '-n', '--all-files'), MANY, 'files'),
        ('excludes', ('-vv', '-c', '1', 'scan', '-n', '--exclude-lines', 'hunter', '--exclude-files', 'ini$',
                      '--exclude-secrets', '^A', '--all-files', 'files'), MANY, 'files'),
        ('exclude-one', ('-v', 'scan', '-n', '--exclude-lines', 'hunter', '--exclude-secrets', '^A', 'many.py'), MANY, ''),
        ('exclude-file', ('-v', 'scan', '-n', '--exclude-files', 'many', 'many.py'), MANY, ''),
        ('no-filters', ('-vv', 'scan', '-n', *B, 'many.py'), (*MANY, NO_FILTERS), ''),
        ('no-plugins', ('-vv', 'scan', '-n', *B, 'many.py', 'a.py'), (*BASE, MANY[4], EDIT % "b['plugins_used'] = []"), ''),
        ('baseline-itself', ('-v', 'scan', '-n', *B, 'b.json'), BASE, ''),
        ('invalid-filter', ('-v', 'scan', '-n', *B, 'many.py'), (*MANY, INVALID), ''),
        ('invalid-filter-unused', ('-v', 'scan', '-n', *B, 'nope'), (*MANY, INVALID), ''),
        ('invalid-filter-all', ('-v', '-c', '1', 'scan', '-n', *B, '--all-files', 'files'), (*MANY, INVALID), 'files'),
        ('invalid-filter-string', ('-v', 'scan', '-n', *B, '--string', AWS), (*MANY, INVALID), ''),
        ('invalid-filter-string-clean', ('-v', 'scan', '-n', *B, '--string', '-'), (*MANY, INVALID), ''),
        ('invalid-filter-allowlisted', ('-v', 'scan', '-n', *B, '--only-allowlisted', 'clean.py', 'allowed.py',
                                       'many.py', 'l.py', 'nope', 'a.py'), (*MANY, INVALID), ''),
        ('allowlisted', ('-vv', 'scan', '-n', '--only-allowlisted', 'allowed.py', 'many.py', 'a.png'), MANY, ''),
        ('allowlisted-all', ('-vv', '-c', '1', 'scan', '-n', '--only-allowlisted', '--all-files', 'files',
                             '--exclude-files', 'e.py$'), MANY, 'files'),
        ('string', ('-vv', 'scan', '-n', '--string', f'{AWS} {AWS} {GITHUB}'), START, ''),
        ('string-allowlisted', ('-v', 'scan', '-n', '--string', f'{AWS} # pragma: allowlist secret'), START, ''),
        ('string-only-verified', ('-v', 'scan', '--only-verified', '--string', GITHUB), START, ''),
        ('only-verified', ('-v', 'scan', '--only-verified', 'sub/b.py'), START, ''),
        ('no-repository', ('-v', 'scan', '-n', '.', 'a.py'), (*START, 'rm -rf .git'), ''),
        ('no-repository-quiet', ('scan', '-n'), (*START, 'rm -rf .git'), ''),
        ('no-repository-file', ('-v', 'scan', '-n', 'clean.py'), (*START, 'rm -rf .git'), ''),
        ('no-repository-allowlisted', ('-v', 'scan', '-n', '--only-allowlisted'), (*START, 'rm -rf .git'), ''),
        ('missing-root', ('-v', '-C', 'gone', 'scan', '-n', 'sub'), START, ''),
        # Python resolves the root by name, so this is the tree itself.
        ('missing-root-part', ('-v', '-C', 'gone/..', 'scan', '-n', 'sub', 'a.py'), START, 'lines'),
        ('nothing-tracked', ('-v', 'scan', '-n'), ('git init -q .', 'echo > a.py'), ''),
        ('redundant-disable', ('-v', 'scan', '-n', '--disable-filter', 'nope', 'clean.py'), START, ''),
        ('list-plugins', ('-v', 'scan', '--list-all-plugins'), START, ''),
        ('update', ('-v', '-c', '1', 'scan', '-n', *B), BASE, 'files'),
        ('crash', ('-vv', 'scan', '-n', 'crash.yaml'), (*START, CRASH), ''),
        ('audit-stats', ('-vvv', 'audit', '--stats', 'b.json'), BASE, ''),
        ('audit-invalid-filter', ('-vvv', 'audit', '--report', 'b.json'), (*MANY, INVALID), ''),
    )),
    *(hook(f'log-{name}', *args, setup=setup, unstable=True) for name, args, setup in (
        ('nothing', ('-n', '-v'), BASE),
        ('many', ('-n', '-vv', 'many.py', './many.txt', 'nope', 'a.png', 'many.ini', 'many.py'), MANY),
        ('known', ('-n', '-v', *B, 'a.py', 'sub/b.py'), BASE),
        ('invalid-filter', ('-n', '-v', *B, 'a.py', 'clean.py'), (*MANY, INVALID, 'git commit -qm x')),
        ('unread', ('-n', '-v', '--disable-filter', 'detect_secrets.filters.common.is_invalid_file', 'nope', 'sub', 'a.py'), BASE),
        ('no-plugins', ('-n', '-v', *B, 'a.py', 'clean.py'), (*BASE, EDIT % "b['plugins_used'] = []")),
    )),
    hook('nothing', '-n'),
    hook('dot-slash', '-n', '--json', './a.py', './sub/b.py'),
    hook('dot-slash-one', '-n', './a.py'),
    hook('dot-slash-known', '-n', *B, './a.py', 'sub/b.py'),
    hook('same-file-twice', '-n', '--json', 'a.py', './a.py', 'a.py'),
    hook('crash', '-n', 'a.py', 'crash.yaml', setup=(*BASE, CRASH)),
    hook('crash-keeps-baseline', '-n', *B, 'a.py', 'crash.yaml', setup=(*BASE, MOVED, CRASH)),
    hook('non-text-two', '-n', '--disable-filter', NON_TEXT, 'a.png', 'a.py', setup=(*BASE, IMAGE)),
    hook('old-too-deep', '-n', *B, 'a.py', setup=(*BASE, OLD, DEEP)),
    hook('clean', '-n', 'clean.py'),
    hook('found', '-n', 'a.py', 'sub/b.py'),
    hook('found-json', '-n', '--json', 'a.py', 'sub/b.py'),
    hook('missing-file', '-n', 'nope'),
    hook('known', '-n', *B, 'a.py', 'sub/b.py'),
    hook('known-moved', '-n', *B, 'a.py', setup=(*BASE, MOVED)),
    hook('known-moved-json', '-n', '--json', *B, 'a.py', setup=(*BASE, MOVED)),
    hook('known-gone', '-n', *B, 'a.py', setup=(*BASE, GONE)),
    hook('known-deleted', '-n', *B, 'sub/b.py', setup=(*BASE, 'rm a.py')),
    hook('new-secret', '-n', *B, 'a.py', setup=(*BASE, f"echo \"w = '{AWS2}'\" >> a.py")),
    hook('unstaged', '-n', *B, 'a.py', setup=(*BASE, 'echo >> b.json')),
    hook('unstaged-other', '-n', *B, 'clean.py', setup=(*BASE, 'echo >> clean.py')),
    hook('unstaged-dot-slash', '-n', '--baseline', './b.json', 'clean.py', setup=(*BASE, 'echo >> b.json')),
    hook('no-repository', '-n', *B, 'a.py', setup=(*BASE, 'rm -rf .git')),
    hook('empty-baseline', '-n', *B, 'clean.py',
         setup=(*START, '$REF scan -n clean.py > b.json', 'git add .', 'echo >> b.json')),
    hook('empty-baseline-found', '-n', *B, 'a.py', setup=(*START, '$REF scan -n clean.py > b.json')),
    hook('no-baseline-file', '-n', '--baseline', 'nope', 'a.py'),
    hook('old', '-n', *B, 'a.py', setup=(*BASE, OLD)),
    hook('old-moved', '-n', *B, 'a.py', setup=(*BASE, OLD, MOVED)),
    hook('old-found', '-n', *B, 'a.py', setup=(*BASE, OLD, f"echo \"w = '{AWS2}'\" >> a.py")),
    hook('new', '-n', *B, 'a.py', setup=(*BASE, NEW)),
    hook('unverifiable', 'sub/b.py'),
    hook('only-verified', '--only-verified', 'sub/b.py'),
    hook('verifiable', 'a.py'),
    # Read a second time as INI, because nothing was found as text.
    scan('only-verified-second-look', '--only-verified', 'a.txt', setup=(*START, ODD_KIND)),
    scan('only-verified-second-look-two', '--only-verified', 'a.txt', 'clean.py', setup=(*START, ODD_KIND)),
    hook('only-verified-second-look', '--only-verified', 'a.txt', setup=(*START, ODD_KIND)),
] + [
    case for name, setup in (
        ('missing-plugin', (PLUGIN,)), ('missing-filter', (FILTER,)), ('missing-module', (MODULE,)),
        ('plugin', (CUSTOM, PLUGIN)), ('filter', (CUSTOM, FILTER)),
        ('plugin-with-error', ("echo 'raise ValueError(1)' > plugin.py", PLUGIN)), ('filter-with-error', ("echo 'raise ValueError(1)' > filter.py", FILTER)),
        ('filter-prints', ("echo 'print(5)' > filter.py", FILTER)),
    ) for case in (
        scan(f'custom-force/{name}', '-n', *B, '--force-use-all-plugins', 'a.py', setup=(*BASE, *setup)),
        scan(f'custom/{name}', '-n', *B, 'hippo.py', 'clean.py', setup=(*BASE, *setup)),
        scan(f'custom-string/{name}', '-n', *B, '--string', 'hippopotamus', setup=(*BASE, *setup)),
        scan(f'custom-nothing-to-scan/{name}', '-n', *B, 'nope', setup=(*BASE, *setup)),
        hook(f'custom/{name}', '-n', *B, 'hippo.py', 'clean.py', setup=(*BASE, *setup)),
        audit(f'custom/{name}', '--report', 'b.json', setup=(*BASE, *setup)),
        audit(f'custom-stats/{name}', '--stats', 'b.json', setup=(*BASE, *setup)),
        audit(f'custom-label/{name}', 'b.json', setup=(*BASE, *setup), stdin='y\nn\n'),
    )
] + [
    # `--diff` loads the filters of both baselines around every secret it shows: those of the second one, and then
    # those of the secret's own.
    audit_with(f'diff-filters/{name}/{where}', verbose, '--diff', 'b.json', 'c.json', stdin='s\ns\nb\nq\n',
          setup=(*TWO, *extra, *(IN % (file, paths) for file in where.split('+'))))
    for name, paths, extra in (
        ('no-dot', ['nothing'], ()),
        ('known-module', ['detect_secrets.filters.heuristic.gone'], ()),
        ('no-module', ['somewhere.drop'], ()),
        ('only-dots', ['..x'], ()),
        ('empty-module', ['.x'], ()),
        ('empty', [''], ()),
        ('url', ['http://x.y/z'], ()),
        ('broken-url', ['http://[x'], ()),
        ('no-file', ['file://nope.py::x'], ()),
        ('no-function', ['file://filter.py'], ("echo 'def drop(secret): pass' > filter.py",)),
        ('three-parts', ['file://filter.py::a::b'], ("echo 'def drop(secret): pass' > filter.py",)),
        ('not-python', ['file://a.py.txt::x'], ('cp a.py a.py.txt',)),
        ('folder', ['file://sub::x'], ()),
        ('prints', ['file://filter.py::drop'], ("echo 'print(5)' > filter.py",)),
        ('raises', ['file://filter.py::drop'], ("echo 'print(5); raise ValueError(1)' > filter.py",)),
        ('exits', ['file://filter.py::drop'], ("echo 'import sys; sys.exit(9)' > filter.py",)),
        ('syntax-error', ['file://filter.py::drop'], ("echo 'def' > filter.py",)),
        ('order', ['file://z.py::x', 'file://B.py::x', 'file://a2.py::x'],
         ("for f in z B a2; do echo \"print('$f')\" > $f.py; done",)),
    ) for where, verbose in (('b.json', ()), ('c.json', ('-v',)), ('b.json+c.json', ()))
] + [
    audit('diff-filters/no-filters-in-second', '--diff', 'b.json', 'c.json', stdin='q\n',
          setup=(*TWO, IN % ('b.json', ['nothing']), IN_SECOND_NONE)),
    audit('diff-filters/nothing-to-show', '--diff', 'b.json', 'd.json', stdin='q\n',
          setup=(*TWO, 'cp b.json d.json', IN % ('b.json', ['nothing']))),
    audit('diff-filters/secret-not-found', '--diff', 'b.json', 'c.json', stdin='s\nq\n',
          setup=(*TWO, IN % ('b.json', ['file://filter.py::x']), "echo 'print(5)' > filter.py", 'echo nothing > a.py')),
    audit('diff-filters/only-other-side', '--diff', 'c.json', 'b.json', stdin='s\ns\ns\n',
          setup=(*TWO, IN % ('c.json', ['file://filter.py::x']), "echo 'print(5)' > filter.py")),
]

DECLARED = [
    (case, name) for name, setup in (('endless.yaml', ENDLESS), ('odd.yaml', ODD_KEY)) for case in (
        scan(f'one/{name}', '-n', name, setup=(*START, setup)),
        scan(f'among-others/{name}', '-n', '--all-files', setup=(*START, setup)),
        scan(f'update/{name}', '-n', '--all-files', *B, setup=(*BASE, setup)),
        scan(f'allowlisted/{name}', '-n', '--only-allowlisted', '--all-files', setup=(*START, setup)),
        hook(f'found/{name}', '-n', 'a.py', name, setup=(*BASE, setup)),
        hook(f'known/{name}', '-n', *B, 'a.py', name, setup=(*BASE, MOVED, setup)),
    )
]


def declared(case: Case, name: str, profile: str) -> tuple:
    got = parity.execute(case, profile, parity.BUILD / profile / case.program)
    error = got['stderr']
    if got['status'] == parity.NOT_PORTED and not got['stdout'] and not got['files'] \
            and name in error and error.count('\n') == 1 and error.endswith('\n'):
        return 'declared', ''
    return 'WRONG', f'  {got}'


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--profile', choices=['plain', 'extras'], default='plain')
    parser.add_argument('-k', metavar='TEXT', default='')
    parser.add_argument('--show', action='store_true')
    args = parser.parse_args()
    parity.check_reference()
    (parity.CACHE / 'home').mkdir(parents=True, exist_ok=True)
    for name, entry in parity.ENTRIES[args.profile].items():
        parity.build(entry, f'{args.profile}/{name}')
    counts = {'same': 0, 'declared': 0, 'missing': 0, 'WRONG': 0}
    for case, name in [(case, None) for case in CASES] + DECLARED:
        if args.k in case.name:
            result, detail = declared(case, name, args.profile) if name else parity.verdict(case, args.profile)
            counts[result] += 1
            print(f'{result:8} {case.name}')
            if args.show and detail:
                print(detail)
    print(f"{args.profile}: {counts['same']} same, {counts['declared']} declared, {counts['missing']} missing, {counts['WRONG']} wrong")
    return 1 if counts['WRONG'] else 0


if __name__ == '__main__':
    sys.exit(main())
