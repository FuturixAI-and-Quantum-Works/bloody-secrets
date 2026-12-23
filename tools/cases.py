"""The command lines whose behaviour the port must reproduce."""
from dataclasses import dataclass
from dataclasses import field
from typing import List
from typing import Tuple


@dataclass(frozen=True)
class Case:
    name: str
    args: Tuple[str, ...]
    program: str = 'detect-secrets'
    # `repo` is a fresh clone of the reference, `django` is Django 5.1, `empty` is no repository.
    tree: str = 'repo'
    stdin: str = ''
    # Shell lines run first, for both sides, with $REF and $REF_HOOK as the reference programs.
    setup: Tuple[str, ...] = ()
    # The reference itself prints different things from run to run (it iterates over sets), so any
    # output seen across several hash seeds is right.
    unstable: bool = False
    profiles: Tuple[str, ...] = ('plain', 'extras')
    # How to compare stderr when `-v` logs several files, whose order means nothing. `files`: whole
    # files may trade places; needs `-c 1`, or the reference mixes them. `lines`: any line may.
    log: str = ''


def scan(name: str, *args: str, **kwargs) -> Case:
    return Case(f'scan/{name}', ('scan', '-n', *args), **kwargs)


def string(name: str, value: str, **kwargs) -> Case:
    return Case(f'string/{name}', ('scan', '-n', '--string', value), **kwargs)


def hook(name: str, *args: str, **kwargs) -> Case:
    return Case(f'hook/{name}', ('-n', *args), program='detect-secrets-hook', **kwargs)


def audit(name: str, *args: str, **kwargs) -> Case:
    kwargs.setdefault('setup', (BASELINE,))
    return Case(f'audit/{name}', ('audit', *args), **kwargs)


# A repository inside the repository, for `-C`.
NESTED = 'git init -q sub && cp -r test_data/files test_data/config.env sub && git -C sub add .'
BASELINE = '$REF scan -n test_data > b.json'
PATTERN = '^test_data/files/.*'
TOKEN = 'c3VwZXIgbG9uZyBzdHJpbmcgc2hvdWxkIGNhdXNlIGVub3VnaCBlbnRyb3B5'

CASES: List[Case] = [
    # Command line
    Case('cli/version', ('--version',)),
    Case('cli/hook-version', ('--version',), program='detect-secrets-hook'),
    Case('cli/no-arguments', ()),
    Case('cli/help', ('--help',)),
    Case('cli/scan-help', ('scan', '--help')),
    Case('cli/audit-help', ('audit', '--help')),
    Case('cli/hook-help', ('--help',), program='detect-secrets-hook'),
    Case('cli/unknown-action', ('frobnicate',)),
    Case('cli/unknown-flag', ('scan', '--bogus')),
    Case('cli/abbreviated-flag', ('scan', '-n', '--list-all')),
    Case('cli/bad-limit', ('scan', '--base64-limit', '9')),
    Case('cli/bad-plugin', ('scan', '--disable-plugin', 'Nope')),
    Case('cli/exclusive-flags', ('scan', '-n', '--only-verified')),
    Case('cli/list-all-plugins', ('scan', '-n', '--list-all-plugins')),

    # One string
    string('nothing', 'hello'),
    string('aws', 'AKIAIOSFODNN7EXAMPLE'),
    string('entropy', TOKEN, unstable=True),
    string('many-tokens', f'AKIAIOSFODNN7EXAMPLE {TOKEN} deadbeef0123', unstable=True),
    Case('string/stdin', ('scan', '-n', '--string'), stdin='AKIAIOSFODNN7EXAMPLE\nsecond\n'),

    # Whole trees
    scan('repo'),
    Case('scan/one-core', ('-c', '1', 'scan', '-n', '--all-files', 'test_data')),
    scan('django', tree='django'),
    scan('not-a-repository', tree='empty', setup=("echo 'password = \"hunter2hunter2\"' > a.py",)),
    scan('not-a-repository-all-files', '--all-files', tree='empty',
         setup=("echo 'password = \"hunter2hunter2\"' > a.py",)),
    scan('empty-file', '--all-files', tree='empty', setup=(': > a.py',)),
    scan('missing-path', 'does/not/exist'),
    Case('scan/custom-root', ('-C', 'sub', 'scan', '-n'), setup=(NESTED,)),
    Case('scan/custom-root-all-files', ('-C', 'sub', 'scan', '-n', '--all-files'), setup=(NESTED,)),
    Case('scan/custom-root-not-a-repository', ('-C', 'test_data', 'scan', '-n')),

    # File formats
    scan('yaml', 'test_data/config.yaml', 'test_data/config2.yaml', 'test_data/only_comments.yaml'),
    scan('ini', 'test_data/config.ini'),
    scan('env', 'test_data/config.env'),
    scan('markdown', 'test_data/config.md'),
    scan('python', 'test_data/each_secret.py'),
    scan('short-files', 'test_data/short_files'),
    scan('long-lines', 'test_data/performance'),
    scan('odd-bytes', '--all-files', tree='empty', setup=(
        r"printf 'password = \"hunter2hunter2\"\r\nsecret = \"abcdefgh1\"\rx\n' > crlf.py",
        r"printf 'password = \"caf\351hunter2\"\n' > latin1.py",
        r"printf 'password = \"hunter2\xe2\x80\xa8more\"\n' > separator.py",
        r"printf '\xef\xbb\xbfpassword: hunter2hunter2\n' > bom.yaml",
        r"printf 'a\0password = \"hunter2hunter2\"\n' > nul.py",
    )),
    scan('symlinks', '--all-files', tree='empty', setup=(
        "echo 'password = \"hunter2hunter2\"' > a.py", 'ln -s a.py b.py', 'ln -s /etc/passwd c.py',
        'ln -s missing d.py',
    )),

    # Options
    scan('slim', '--slim', 'test_data'),
    scan('disable-plugin', '--disable-plugin', 'KeywordDetector', 'test_data'),
    scan('limits', '--base64-limit', '3', '--hex-limit', '2', 'test_data'),
    scan('exclude-files', '--exclude-files', PATTERN, 'test_data'),
    scan('exclude-files-twice', '--exclude-files', PATTERN, '--exclude-files', 'ini$', 'test_data'),
    scan('exclude-lines', '--exclude-lines', 'AWS.*', 'test_data'),
    scan('exclude-secrets', '--exclude-secrets', '^AKIA', 'test_data'),
    scan('exclude-lookbehind', '--exclude-secrets', r'(?<=A)K(?P<x>I)A(?!z)', 'test_data'),
    scan('exclude-invalid', '--exclude-secrets', '(', 'test_data'),
    scan('disable-filter', '--disable-filter',
         'detect_secrets.filters.heuristic.is_sequential_string', 'test_data'),
    scan('only-allowlisted', '--only-allowlisted', 'test_data', 'tests/plugins',
         setup=("find . -name '*.py' -empty -delete",)),
    # Upstream raises ValueError on an empty file.
    scan('only-allowlisted-empty-file', '--only-allowlisted', 'detect_secrets/plugins'),
    scan('word-list', '--word-list', 'test_data/word_list.txt', 'test_data', profiles=('extras',)),
    scan('gibberish-limit', '--gibberish-limit', '2', 'test_data', profiles=('extras',)),

    # Python plugins and filters
    scan('custom-plugin', '-p', 'testing/plugins.py', 'testing'),
    scan('custom-filter', '-f', 'testing/custom_filters.py::is_invalid_secret', 'test_data'),

    # Baselines
    scan('update-baseline', '--baseline', 'b.json', 'test_data', setup=(BASELINE,)),
    scan('update-old-baseline', '--baseline', 'test_data/baseline.file', 'test_data'),
    scan('update-all-plugins', '--baseline', 'b.json', '--force-use-all-plugins', 'test_data',
         setup=('$REF scan -n --disable-plugin KeywordDetector test_data > b.json',)),
    scan('missing-baseline', '--baseline', 'nope.json'),
    scan('broken-baseline', '--baseline', 'b.json', setup=('echo "{" > b.json',)),
    scan('incomplete-baseline', '--baseline', 'b.json', setup=('echo "{}" > b.json',)),

    # Verification. The harness blocks the network, so this is the "cannot reach it" path.
    Case('verify/unreachable', ('scan', 'test_data/each_secret.py')),
    Case('verify/only-verified', ('scan', '--only-verified', 'test_data/each_secret.py')),

    # Pre-commit hook
    hook('clean-file', 'test_data/files/file_with_no_secrets.py'),
    hook('secret', 'test_data/files/file_with_secrets.py'),
    hook('many-files', 'test_data/each_secret.py', 'test_data/config.yaml', 'test_data/config.ini'),
    hook('json', '--json', 'test_data/each_secret.py'),
    hook('missing-file', 'nope.py'),
    hook('known-secrets', '--baseline', 'b.json', 'test_data/each_secret.py',
         setup=(BASELINE, 'git add b.json')),
    hook('new-secret', '--baseline', 'b.json', 'test_data/each_secret.py',
         setup=('$REF scan -n test_data/files > b.json', 'git add b.json')),
    hook('moved-lines', '--baseline', 'b.json', 'test_data/each_secret.py',
         setup=(BASELINE, 'git add b.json', "sed -i '1i #' test_data/each_secret.py")),
    hook('unstaged-baseline', '--baseline', 'b.json', 'setup.py',
         setup=(BASELINE, 'git add b.json', 'echo >> b.json')),
    # `plain` crashes here, because this baseline asks for the gibberish filter.
    hook('gibberish-baseline', '--baseline', '.secrets.baseline', 'setup.py'),

    # Logging
    Case('log/lines', ('-vv', 'scan', '-n', 'test_data/each_secret.py'), unstable=True),
    Case('log/yaml', ('-vv', 'scan', '-n', 'test_data/config.yaml'), unstable=True),
    Case('log/repo', ('-vv', '-c', '1', 'scan', '-n'), log='files'),
    Case('log/repo-parallel', ('-v', 'scan', '-n'), log='lines'),
    Case('log/allowlisted', ('-v', 'scan', '-n', '--only-allowlisted', 'test_data/each_secret.py', 'setup.py'),
         unstable=True),
    Case('log/string', ('-v', 'scan', '-n', '--string', 'AKIAIOSFODNN7EXAMPLE')),
    Case('log/not-a-repository', ('-v', 'scan', '-n'), tree='empty', setup=('echo > a.py',)),
    hook('log', '-v', 'test_data/each_secret.py', 'nope.py', 'test_data/config.ini', unstable=True),

    # Audit
    audit('stats', '--stats', 'b.json'),
    Case('audit/stats-log', ('-vvv', 'audit', '--stats', 'b.json'), setup=(BASELINE,)),
    audit('stats-json', '--stats', '--json', 'b.json'),
    audit('report', '--report', 'b.json'),
    audit('report-only-real', '--report', '--only-real', 'b.json'),
    audit('report-only-false', '--report', '--only-false', 'b.json'),
    audit('two-files-without-diff', 'b.json', 'b.json'),
    audit('label', 'b.json', stdin='y\nn\ns\nb\nx\nn\nq\n'),
    audit('label-end-of-input', 'b.json', stdin='y\n'),
    audit('diff', '--diff', 'b.json', 'c.json', stdin='s\ns\nq\n', setup=(
        BASELINE, '$REF scan -n --base64-limit 3 test_data > c.json')),
]
