"""Random trees, files and command lines for `fuzz.py`.

A case is JSON: `{"profile": ..., "steps": [...]}`. Text stands for bytes as in Python's `surrogateescape`,
and `{cwd}` in an argument or a link for the tree's own path, `{samples}` for `python_samples`. With `"guarded"`,
some `GIT_` variables are set. Steps:

    ["write", PATH, TEXT]   ["mkdir", PATH]   ["link", PATH, TARGET]   ["rm", PATH]   ["chmod", PATH, MODE]
    ["prepend", PATH, TEXT]
    ["git", ARG...]   ["copy", PATH]    a folder of the reference repository
    ["home", NAME, TEXT]   a file in the home directory   ["index", HOW, AT]   damages git's index
    ["make", PATH, ARGS]            PATH becomes what the reference prints
    ["edit", PATH, [[OP, ...]...]]  changes a baseline, see `edit`
    ["run", PROGRAM, ARGS, STDIN, SAVE]   the compared runs; SAVE is null or where to put stdout

To add an option, add a line to `scan_options` or `shared_options`.
"""
import ast
import base64
import json
import os
import pickle
import random
import re
import re._constants as sre
import re._parser as sre_parse
import string
import subprocess
import uuid
from pathlib import Path

MAIN = 'detect-secrets'
HOOK = 'detect-secrets-hook'
FILTERS = 'detect_secrets.filters.'
B64 = string.ascii_letters + string.digits + '+/'
WORDS = ('password', 'secret', 'token', 'api_key', 'apikey', 'db_pass', 'aws_secret_access_key', 'private_key', 'passwd',
         'secrete', 'contrasena', 'user', 'url', 'name', 'value', 'id', 'SECRET_KEY', 'my_password_x', 'Auth', 'x')


def as_text(data: bytes) -> str:
    return data.decode('utf-8', 'surrogateescape')


# Text from regular expressions

# From `python_samples`: plugins and filters that end well and don't print. Some remember what they saw, so the
# order of the files matters to them.
PLUGIN_FILES = ('simple', 'simple', 'several', 'lines', 'verified', 'twice', 'oddsecret', 'samename', 'sametype', 'static', 'inherits')
FILTER_NAMES = (
    'by_file by_line by_line_file by_context by_line_context by_secret by_secret_line by_secret_plugin by_secret_context by_all '
    'with_default with_rest no_arguments unknown_argument returns_text stateful small is_line_allowlisted is_sequential_string'
).split()
# Names that fail in different ways, or load a file that does.
BROKEN_FILTERS = (
    'nothing', '', '.', '.x', '..x', 'a..b', 'x.', ' .x', 'é.x', 'os.path.exists', 'http://x.y/z', 'http://[x', 'a:b.c', 'FILE://filter.py::drop',
    'file://', 'file://x.py', 'file://filter.py', 'file://filter.py::a::b', 'file://sub::x', 'file://words.txt::x', 'file://{samples}/syntax.py::x',
    'file://{samples}/prints.py::x', 'file://{samples}/noimport.py::x', 'acme_filters', 'acme_filters.nope', 'json.decoder.x.y',
)
ODD_FILTERS = ('type_error', 'os_error', 'value_error', 'missing', 'Callable', 'instance', 'constant')
OWN_PLUGIN = '''import re
from detect_secrets.plugins.base import RegexBasedDetector


class HippoDetector(RegexBasedDetector):
    secret_type = 'Hippo'
    denylist = (re.compile(r'(?:hippo|pass|key)\\w*'),)
'''
OWN_FILTER = 'def drop(secret, line="", plugin=None):\n    return len(secret) % 3 == 0\n'
GIT_CONFIGS = (
    '[user]\n\tname = Zo\u00eb\n', '[core]\n\tautocrlf = input\n', '[core]\n\tquotePath = false\n', '[core]\n\tquotepath=off\n[alias]\n\tst = status # x\n',
    '[core]\n\tprecomposeUnicode = true\n\tignoreCase = true\n', '[index]\n\tversion = 4\n', '[feature]\n\tmanyFiles = true\n', '[init]\n\tdefaultBranch = main\n',
    '[safe]\n\tdirectory = *\n', '; nothing\n', '[core\n', '[include]\n\tpath = other\n', '[core]\n\tbare = false\n', '[column]\n\tui = always\n',
)


PIECES = (
    'api', 'key', 'auth', 'service', 'account', 'db', 'database', 'priv', 'private', 'client', 'pass', 'password', 'passwd', 'pwd', 'secret',
    'contrase\u00f1a', 'contrasena', 'token', 'pw', 'word', 'w', 's', 'id', 'x', '1', 'cloudant', 'cl', 'ibm', 'cloud', 'iam', 'cos', 'hmac', 'access',
    'softlayer', 'sl', 'aws', 'artifactory', '\u017fecret', '\u212aey',
)


def from_regex(rng: random.Random, pattern: re.Pattern) -> str:
    groups = {}

    def one_of(items) -> str:
        wanted, negated = [], items[0][0] is sre.NEGATE
        for op, value in items:
            if op is sre.LITERAL:
                wanted.append(chr(value))
            elif op is sre.RANGE:
                wanted.extend(map(chr, range(value[0], min(value[1], value[0] + 300) + 1)))
            elif op is sre.CATEGORY:
                name = str(value)
                full = {'DIGIT': string.digits, 'WORD': string.ascii_letters + '_9', 'SPACE': ' \t'}[name.split('_')[-1]]
                wanted.extend(full if 'NOT' not in name else [c for c in string.printable[:95] if c not in full])
        if negated:
            wanted = [c for c in string.printable[:95] if c not in wanted] or ['~']
        return rng.choice(wanted)

    def walk(items) -> str:
        out = []
        for op, value in items:
            if op is sre.LITERAL:
                c = chr(value)
                out.append(rng.choice((c, c.upper(), c.lower())) if pattern.flags & re.I else c)
            elif op is sre.NOT_LITERAL:
                out.append(rng.choice([c for c in string.ascii_letters if c != chr(value)]))
            elif op is sre.ANY:
                out.append(rng.choice(string.printable[:95]))
            elif op is sre.IN:
                out.append(one_of(value))
            elif op is sre.BRANCH:
                out.append(walk(rng.choice(value[1])))
            elif op is sre.SUBPATTERN:
                text = walk(value[3])
                groups[value[0]] = text
                out.append(text)
            elif op is sre.ATOMIC_GROUP:
                out.append(walk(value))
            elif op in (sre.MAX_REPEAT, sre.MIN_REPEAT, sre.POSSESSIVE_REPEAT):
                low, high, body = value
                extra = rng.choice((0, 0, 1, 2, rng.randrange(12)))
                out.append(''.join(walk(body) for _ in range(min(low + extra, int(high)))))
            elif op is sre.GROUPREF:
                out.append(groups.get(value, ''))
            elif op is sre.GROUPREF_EXISTS:
                out.append(walk(value[1] if groups.get(value[0]) else value[2] or []))
        return ''.join(out)

    return walk(sre_parse.parse(pattern.pattern, pattern.flags & ~re.U))


# Real material

class Material:
    """Texts to cut files from, and the patterns of every plugin."""

    def __init__(self, ref: Path, django: Path, cache: Path) -> None:
        saved = cache / 'material.pickle'
        if saved.exists():
            self.files, self.literals = pickle.loads(saved.read_bytes())
        else:
            self.files, self.literals = self.read(ref, django)
            cache.mkdir(parents=True, exist_ok=True)
            part = cache / f'material.{os.getpid()}'
            part.write_bytes(pickle.dumps((self.files, self.literals)))
            part.rename(saved)
        from detect_secrets.core.plugins.util import get_mapping_from_secret_type_to_class
        self.plugins = {}
        for plugin in get_mapping_from_secret_type_to_class().values():
            made = plugin()
            self.plugins[plugin.__name__] = list(getattr(made, 'denylist', []))
        self.plugins = {name: [p for p in patterns if hasattr(p, 'pattern')] for name, patterns in self.plugins.items()}
        from detect_secrets.plugins import keyword
        tables = [value for value in vars(keyword).values() if isinstance(value, dict)]
        self.plugins['KeywordDetector'] = [key for table in tables for key in table if isinstance(key, re.Pattern)]
        self.kinds = sorted(self.files)

    @staticmethod
    def read(ref: Path, django: Path) -> tuple:
        rng = random.Random(0)
        files, literals = {}, set()
        for root, keep in ((ref, 10**9), (django, 40)):
            names = subprocess.run(['git', '-C', str(root), 'ls-files', '-z'], capture_output=True, check=True).stdout
            by_kind = {}
            for name in sorted(names.decode().split('\0')[:-1]):
                by_kind.setdefault(Path(name).suffix, []).append(root / name)
            for kind, paths in by_kind.items():
                for path in rng.sample(paths, min(keep, len(paths))):
                    if path.is_file() and not path.is_symlink():
                        files.setdefault(kind, []).append(as_text(path.read_bytes()[:400_000]))
        for path in sorted((ref / 'tests').rglob('*.py')):
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) > 3:
                    literals.add(node.value)
        return files, sorted(literals)


class Maker:
    def __init__(self, rng: random.Random, material: Material, profile: str) -> None:
        self.rng, self.material, self.profile = rng, material, profile
        self.paths = []         # files that hold text
        self.folders = ['.']
        self.used = []          # secrets, to build patterns and word lists from
        self.custom = self.maybe(.35)
        # The original's worker processes share nothing, so what a plugin remembers depends on their number.
        self.parallel = self.maybe(.1)

    def maybe(self, chance: float) -> bool:
        return self.rng.random() < chance

    # Secrets

    def secret(self) -> str:
        rng = self.rng
        if self.used and self.maybe(.12):
            return rng.choice(self.used)
        kind = rng.randrange(12)
        if kind < 6:
            name = rng.choice([n for n, p in self.material.plugins.items() if p and n != 'KeywordDetector'])
            made = from_regex(rng, rng.choice(self.material.plugins[name]))
            if name == 'JwtTokenDetector' and self.maybe(.8):
                parts = [json.dumps(p).encode() for p in ({'alg': 'HS256', 'typ': 'JWT'}, {'sub': rng.choice(WORDS), 'iat': rng.randrange(10**9)})]
                made = '.'.join(base64.urlsafe_b64encode(p).decode().rstrip('=') for p in (*parts, rng.randbytes(20))[:rng.choice((2, 3, 3))])
        elif kind == 6:
            made = ''.join(rng.choices(B64, k=rng.choice((8, 20, 32, 40, 64)))) + rng.choice(('', '=', '=='))
        elif kind == 7 and self.maybe(.3):
            made = '.'.join(str(rng.choice((8, 10, 127, 169, 172, 192, 168, 254, 16, 255, rng.randrange(256)))) for _ in range(4)) + rng.choice(('', ':80'))
        elif kind == 7:
            made = ''.join(rng.choices('0123456789abcdef', k=rng.choice((8, 10, 16, 32, 40))))
        elif kind == 8:
            made = rng.choice(self.material.literals)
        elif kind == 9:
            made = from_regex(rng, rng.choice(self.material.plugins['KeywordDetector'])) if self.maybe(.3) else rng.choice((
                str(uuid.UUID(int=rng.getrandbits(128))), 'abcdefghijklmnop', '0123456789abcdef', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
                '{{ secret_thing }}', '${SECRET_THING}', '<secret-thing>', '$hunter2hunter2', '*********', 'aaaaaaaaaaaa', '1',
            ))
        elif kind == 10:
            made = ''.join(rng.choices(string.ascii_lowercase + string.digits, k=rng.randrange(4, 24)))
        else:
            made = ''.join(rng.choices(string.printable[:95] + '\u00e9\u00a8\u0130\u017f\u212a\u65e5\U00010400\x0b\x1c\u2028', k=rng.randrange(3, 24)))
        if self.maybe(.05) and made:
            # One character off, or cut short.
            at = rng.randrange(len(made))
            made = made[:at] + rng.choice(('', ' ', '\u0130', '-', '_', '"', made[at] * 2)) + made[at + 1:]
        self.used.append(made)
        return made

    def keyword(self) -> str:
        """A word, or pieces of the names that rules look for, run together."""
        rng = self.rng
        if self.maybe(.6):
            return rng.choice(WORDS)
        made = ''
        for _ in range(rng.choice((1, 2, 2, 3))):
            piece = rng.choice(PIECES)
            if self.maybe(.2):
                piece = piece[:rng.randrange(1, len(piece) + 1)]
            made += rng.choice(('', '', '_', '-')) * bool(made) + rng.choice((piece, piece, piece.title(), piece.upper()))
        return made

    def key(self) -> str:
        return self.keyword() if self.maybe(.8) else self.rng.choice((
            '"password"', "'token'", '1', 'null', 'yes', '? a', 'a b', 'pass:word', '__line__', '__value__', '-', '~', 'caf\u00e9', '[a]', '{a: b}',
            '!!str x', '&k key', '*a', '"a\\tb"', '1.5', '2001-01-01', 'PassWord', 'password[]', 'api.key', 'x' * 130, '=', '@a', '%x', '`a`',
        ))

    def pragma(self, line: str) -> list:
        """`line` marked as allowed, in one of the comment styles, or nearly so."""
        rng = self.rng
        start, end = rng.choice((('#', ''), ('//', ''), ('/*', ' */'), ("'", ''), ('--', ''), ('<!--', ' -->'), (';', ''), ('/*', '*/')))
        text = rng.choice(('pragma: allowlist secret', 'pragma: whitelist secret', 'pragma:allowlist secret', 'pragma: allowlist-secret',
                           'pragma: allowlist secret because', 'Pragma: allowlist secret', 'pragma: allowlist  secret'))
        if self.maybe(.3):
            text = rng.choice(('pragma: allowlist nextline secret', 'pragma: allowlist-nextline secret', 'pragma: whitelist nextline secret',
                               'pragma: allowlist nextline-secret', 'pragma:allowlist-nextline-secret'))
            return [rng.choice(('', '', ' ', 'x ')) + f'{start}{rng.choice(("", " "))}{text}{end}', line]
        return [f'{line}{rng.choice(("", " ", "  ", chr(9)))}{start}{rng.choice((" ", "", "  "))}{text}{end}{rng.choice(("", " "))}']

    def line(self, kind: str) -> list:
        rng = self.rng
        if self.maybe(.02):
            # This plugin wants the whole line.
            return [from_regex(rng, self.material.plugins['TelegramBotTokenDetector'][0])]
        name, value = self.keyword(), self.secret()
        quote = rng.choice(('"', "'", '`', '', '"'))
        if self.maybe(.03):
            # One rule allows up to 50 characters here.
            gap = ''.join(rng.choices('(.,-+>\u00e9)', k=rng.choice((1, 5, 49, 50, 51, 52))))
            return [f'{rng.choice(("", "x "))}{name}{gap}{rng.choice(("", " ", "  "))}{quote or chr(34)}{value}{quote or chr(34)};']
        style = rng.randrange(14)
        if kind in ('.yaml', '.yml', '.eyaml') and style < 10:
            style = rng.choice((1, 1, 1, 9))
        made = (
            f'{name} = {quote}{value}{quote}', f'{name}: {quote}{value}{quote}', f'{name}={quote}{value}{quote}',
            f'{name} := {quote}{value}{quote}', f'if ({name} == {quote}{value}{quote}) {{', f'if ({quote}{value}{quote} != {name}) {{',
            f'"{name}": "{value}",', f'{name}->set({quote}{value}{quote});', f'{name} {quote}{value}{quote};', value,
            f'{name} = {quote}{value}{quote}, {quote}{value}{quote}, {value}', f'{name} = get_{name}("{value}")',
            f'{name} = {quote}{value}{quote} {rng.choice(WORDS)} = {quote}{self.secret()}{quote}',
            f'https://{name}:{value}@example.com/{name}',
        )[style]
        made = rng.choice(('', '', '', '  ', '\t', '    ')) + made + rng.choice(('', '', '', ' ', '  \t', ';'))
        return self.pragma(made) if self.maybe(.15) else [made]

    # Files

    def excerpt(self, kind: str) -> list:
        texts = self.material.files.get(kind) or self.material.files[self.rng.choice(self.material.kinds)]
        lines = self.rng.choice(texts).splitlines()
        at = self.rng.randrange(max(1, len(lines)))
        return lines[at:at + self.rng.choice((3, 10, 40, 40, 400))]

    def ini(self) -> list:
        rng = self.rng
        out = [] if self.maybe(.3) else [f'[{rng.choice(WORDS)}]']
        for _ in range(rng.randrange(1, 9)):
            key, value = self.key(), self.secret() if self.maybe(.6) else rng.choice(('yes', '', '%(x)s', 'a b', '"q" r'))
            out.append(rng.choice((f'{key} = {value}', f'{key}={value}', f'{key}: {value}', f'{key}', f'{key} =', f'{key} = "{value}"',
                                   f"{key} = '{value}'", f'    {value}', f'# {value}', f'; {value}', '', f'[{key}]', f' {key} = {value}')))
        return out

    def yaml(self) -> list:
        rng = self.rng

        def node(depth: int, pad: str) -> list:
            style = rng.randrange(13 if depth < 3 else 8)
            value = self.secret() if self.maybe(.7) else rng.choice(('1', 'null', 'yes', '~', '1.5', 'text', '0x1F', '1:30', '=', '<<'))
            if style < 3:
                return [f' {value}']
            if style == 3:
                return [f' "{value}"' if '"' not in value and '\\' not in value else f" '{value}'"]
            if style == 4:
                return [f' {rng.choice(("|", ">", "|-", ">+", "|2"))}', f'{pad}  {value}', f'{pad}  {self.secret()}']
            if style == 5:
                return [f' {rng.choice(("!!str", "!!binary", "&a", "!custom", "!!int", "*a"))} {rng.choice((value, "QUtJQUlPU0ZPRE5ON0VYQU1QTEU=", ""))}']
            if style == 6:
                return [f' [{value}, "{rng.choice(WORDS)}", {{{rng.choice(WORDS)}: {value}}}]']
            if style == 7:
                return [f' {value}', f'{pad}  {self.secret()}']
            if style < 11:
                return ['', *mapping(depth + 1, pad + '  ')]
            return ['', *(f'{pad}- {self.secret()}' for _ in range(rng.randrange(1, 4)))]

        def mapping(depth: int, pad: str) -> list:
            out = []
            for _ in range(rng.randrange(1, 5)):
                first, *rest = node(depth, pad)
                out += [f'{pad}{self.key()}:{first}', *rest]
                if self.maybe(.1):
                    out.append(rng.choice(('', f'{pad}# {self.secret()}', '---', '...')))
            return out

        return mapping(0, '')

    def data(self, depth: int = 0):
        rng = self.rng
        kind = rng.randrange(8 if depth < 3 else 5)
        if kind < 3:
            return self.secret()
        if kind < 5:
            return rng.choice((None, True, 1, 2.5, '', 'text'))
        if kind == 5:
            return [self.data(depth + 1) for _ in range(rng.randrange(4))]
        return {rng.choice(WORDS): self.data(depth + 1) for _ in range(rng.randrange(1, 5))}

    def notebook(self) -> dict:
        cells = [{
            'cell_type': 'code', 'execution_count': n, 'id': '%08x' % self.rng.getrandbits(32), 'metadata': {},
            'outputs': [{'data': {'image/png': base64.b64encode(self.rng.randbytes(60)).decode()}, 'output_type': 'display_data'}],
            'source': [line + '\n' for line in self.line('.py') + self.line('.py')],
        } for n in range(self.rng.randrange(1, 4))]
        return {'cells': cells, 'metadata': {'language_info': {'name': 'python'}}, 'nbformat': 4, 'nbformat_minor': 5}

    def lock(self) -> dict:
        return {'name': 'x', 'lockfileVersion': 2, 'packages': {f'node_modules/{w}': {
            'version': '1.2.3', 'resolved': f'https://registry.npmjs.org/{w}/-/{w}-1.2.3.tgz',
            'integrity': 'sha512-' + base64.b64encode(self.rng.randbytes(64)).decode(),
        } for w in self.rng.sample(WORDS, 3)}}

    def content(self, name: str) -> str:
        rng = self.rng
        kind = os.path.splitext(name)[1]
        if self.maybe(.04):
            return rng.choice(('', '\n', ' ', '\ufeff', '\r\n', 'x'))
        if self.maybe(.03):
            return as_text(rng.randbytes(rng.randrange(200)))
        style = rng.random()
        if kind in ('.yaml', '.yml', '.eyaml') and style < .7 or style < .02:
            lines = self.yaml()
        elif kind in ('.ini', '.cfg', '.conf', '.properties', '.env', '.toml', '') and style < .7 or style < .08:
            lines = self.ini()
        elif kind == '.ipynb':
            lines = json.dumps(self.notebook(), indent=1).split('\n')
        elif 'lock' in name:
            lines = json.dumps(self.lock(), indent=2).split('\n')
        elif kind == '.json' and style < .8:
            lines = json.dumps(self.data(), indent=rng.choice((None, 2, 4)), ensure_ascii=self.maybe(.5)).split('\n')
        elif style > .85:
            lines = rng.choice(self.material.literals).split('\n')
        else:
            lines = self.excerpt(kind)
        for _ in range(rng.choice((0, 1, 1, 2, 4, 12))):
            at = rng.randrange(len(lines) + 1)
            lines[at:at] = self.line(kind)
        if self.maybe(.05) and lines:
            at = rng.randrange(len(lines))
            lines[at] += rng.choice(('x', ' ', 'a1', '= "')) * rng.choice((300, 5000, 40000))
        end = rng.choice(('\n',) * 12 + ('\r\n', '\r\n', '\r'))
        text = end.join(lines) + rng.choice((end, end, end, '', end * 2))
        if self.maybe(.06):
            at = rng.randrange(len(text) + 1)
            text = text[:at] + rng.choice(('\udcff', '\udce9', '\0', '\x0b', '\x0c', '\x1c', '\x85', '\u2028', '\ufeff', '\r', '\t', '\udced\udca0\udc80', '\ufffd')) + text[at:]
        if self.maybe(.03):
            text = '\ufeff' + text
        return text

    def name(self) -> str:
        rng = self.rng
        kind = rng.choice((
            '.py', '.py', '.js', '.yaml', '.yaml', '.yml', '.ini', '.ini', '.env', '.cfg', '.conf', '.properties', '.toml', '.json', '.json',
            '.ipynb', '.md', '.txt', '.txt', '', '', '.go', '.java', '.php', '.swift', '.cls', '.m', '.c', '.cs', '.cpp', '.tf', '.eyaml',
            '.example', '.xml', '.sh', '.html', '.po', '.lock', '.png', '.css', '.PY', '.pem', '.pyi',
        ))
        stem = rng.choice(('a', 'b', 'c', 'd', 'config', 'main', 'test_x', 'settings', 'data'))
        if self.maybe(.08):
            stem = rng.choice(('with space', '-dash', 'caf\u00e9', '\u65e5\u672c', 'swagger', 'a.b', '.hidden', 'quo"te', 'new\nline', 'tab\t', 'back\\slash',
                               'sep\u2028x', ' lead', '{x}', '$HOME', 'x:y', '%s', "it's", 'a' * 120))
        if self.maybe(.05):
            return rng.choice(('package-lock.json', 'yarn.lock', 'Pipfile.lock', 'poetry.lock', '.env', 'Dockerfile', 'go.sum', 'composer.lock', 'pnpm-lock.yaml'))
        return stem + kind

    def tree(self) -> list:
        """Steps that make a small tree, and perhaps a repository or two."""
        rng, steps = self.rng, []
        for folder in rng.sample(('sub', 'sub/deep', 'tests', 'with space', 'swagger', '.config', 'caf\u00e9'), rng.choice((0, 1, 1, 2, 3))):
            steps.append(['mkdir', folder])
            self.folders.append(folder)
        repository = self.maybe(.8)
        if repository:
            steps.append(['git', 'init', '-q', '.'])
            if len(self.folders) > 1 and self.maybe(.1):
                steps.append(['git', 'init', '-q', rng.choice(self.folders[1:])])
        for _ in range(rng.choice((1, 1, 2, 3, 4, 6, 9))):
            steps.append(self.file())
        if self.maybe(.12):
            for _ in range(rng.randrange(1, 4)):
                target = rng.choice((*self.paths, *self.folders, 'missing', '/etc/passwd', '{cwd}/' + self.paths[0], '..', 'loop'))
                name = os.path.normpath(os.path.join(rng.choice(self.folders), rng.choice(('link', 'link.py', 'loop', 'link.yaml'))))
                steps.append(['link', name, target])
                self.paths.append(name)
        if self.maybe(.05):
            steps.append(['write', '.gitignore', rng.choice(('*.py\n', 'sub\n', '*\n', 'a.*\n'))])
        if self.maybe(.03):
            steps.append(['chmod', rng.choice(self.paths), rng.choice((0, 0o755))])
        if repository and self.maybe(.93):
            steps.append(['git', 'add', rng.choice(('-A', '-A', '-A', '-A', self.folders[-1]))])
        if self.custom:
            steps += [['write', 'plugin.py', OWN_PLUGIN], ['write', 'filter.py', OWN_FILTER]]
        if repository and self.maybe(.35):
            steps += [step for _ in range(rng.choice((1, 1, 2, 3))) for step in self.git()]
        return steps

    def git(self) -> list:
        """Steps that leave a repository in some less usual state."""
        rng = self.rng
        path, folder = rng.choice(self.paths), rng.choice(self.folders)
        other = os.path.normpath(os.path.join(folder, 'moved' + os.path.splitext(path)[1]))
        commit = ['git', 'commit', '-qm', 'x']
        config = rng.choice(GIT_CONFIGS)
        return rng.choice((
            [commit], [commit], [commit, ['git', 'checkout', '-q', '--detach']], [commit, ['git', 'pack-refs', '--all']],
            [['git', 'rm', '-q', '-f', '--cached', path]], [commit, ['git', 'mv', path, other]], [commit, ['rm', path]],
            [['git', 'rm', '-q', '-f', '--cached', path], ['git', 'add', '-N', path]],
            [['git', 'update-index', rng.choice(('--assume-unchanged', '--skip-worktree', '--chmod=+x', '--force-remove')), path]],
            [['git', 'update-index', '--index-version', rng.choice('234')]], [['git', 'update-index', rng.choice(('--split-index', '--untracked-cache'))]],
            [['home', '.gitconfig', config]], [['home', '.gitconfig', config], ['git', 'add', '-A']],
            [['git', 'config', *rng.choice((
                ('core.quotePath', 'false'), ('core.bare', 'true'), ('core.worktree', '..'), ('core.ignoreCase', 'true'), ('core.sparseCheckout', 'true'),
                ('extensions.nonsense', 'x'), ('core.repositoryFormatVersion', '1'), ('user.name', 'y'), ('index.version', '4'), ('core.splitIndex', 'true')))]],
            [commit, ['git', 'worktree', 'add', '-q', 'tree']], [['git', 'init', '-q', folder], ['git', '-C', folder, *commit[1:], '--allow-empty'], ['git', 'add', '-A']],
            [['write', folder + '/.git', 'gitdir: nowhere\n']],
            [commit, ['git', 'checkout', '-qb', 'b'], ['prepend', path, 'b\n'], ['git', *commit[1:], '-a'], ['git', 'checkout', '-q', '-'], ['prepend', path, 'c\n'],
             ['git', *commit[1:], '-a'], ['git', 'merge', '-q', 'b']],
            [['index', rng.choice(('cut', 'flip', 'flip', 'empty')), rng.randrange(100000)]], [['write', '.git/HEAD', rng.choice(('ref: refs/heads/x\n', 'x', ''))]],
            # Only the names of the shared index are missing from the index itself.
            [['git', 'update-index', '--split-index']], [['git', 'update-index', '--split-index'], ['prepend', path, 'b\n'], ['git', 'add', path]],
            # A file that both sides of a merge add has no first stage.
            [['git', 'rm', '-q', '-f', '--cached', path], [*commit, '--allow-empty'], ['git', 'checkout', '-qb', 'b'], ['git', 'add', '-f', path], commit,
             ['git', 'checkout', '-q', '-'], ['write', path, self.content(path)], ['git', 'add', '-f', path], commit, ['git', 'merge', '-q', 'b']],
            [['rm', '.git/index']], [['write', '.git/info/exclude', '*.py\n'], ['git', 'add', '-A']],
        ))

    def custom_options(self) -> list:
        rng, out = self.rng, []
        for name in rng.sample([p for p in PLUGIN_FILES if not self.parallel or p != 'lines'], rng.choice((0, 1, 1, 1, 2))):
            out.append(self.option(rng.choice(('-p', '--plugin')), f'{{samples}}/{name}.py'))
        for _ in range(rng.choice((0, 1, 1, 2)) if out else rng.choice((1, 1, 2, 3))):
            name = rng.choice(FILTER_NAMES if self.maybe(.95) else ODD_FILTERS)
            if self.parallel and name == 'stateful':
                continue
            out.append(self.option(rng.choice(('-f', '--filter')), rng.choice((f'{{samples}}/acme_filters.py::{name}', f'acme_filters.{name}'))))
        if self.maybe(.2):
            out.append(self.option('-p', 'plugin.py'))
        if self.maybe(.15):
            out.append(self.option('-f', 'filter.py::drop'))
        if self.maybe(.03):
            out.append(rng.choice((['-p', 'nope.py'], ['-p', '.'], ['-f', 'nope.py::x'], ['-f', 'nodot'], ['-f', 'acme_filters.nope'], ['-f', FILTERS + 'heuristic.is_lock_file'])))
        return out

    def file(self) -> list:
        name = os.path.normpath(os.path.join(self.rng.choice(self.folders), self.name()))
        self.paths.append(name)
        return ['write', name, self.content(name)]

    def change(self) -> list:
        """Steps that change the tree a little."""
        rng = self.rng
        steps = []
        for _ in range(rng.randrange(1, 4)):
            kind = rng.randrange(6)
            if kind < 3:
                steps.append(self.file())
            elif kind == 3:
                steps.append(['rm', rng.choice(self.paths)])
            else:
                steps.append(['prepend', rng.choice(self.paths), '\n'.join(self.line('')) + '\n' if self.maybe(.5) else '# x\n'])
        steps.append(['git', 'add', '-A'])
        return steps

    # Command lines

    def pattern(self) -> str:
        rng = self.rng
        kind = rng.randrange(8)
        if kind < 3 and self.used:
            text = rng.choice(self.used)
            at = rng.randrange(max(1, len(text)))
            return re.escape(text[at:at + rng.randrange(1, 9)])
        if kind == 3:
            return re.escape(rng.choice(self.paths))
        return rng.choice((
            r'.*\.md$', '(?i)test', 'password', '^x', r'\.(yaml|ini)$', '^sub/', r'(?<=A)K', r'(?!a)\w{8}', r'^\S+$', '[A-Z]{4,}', '', r'\d+', 'a|b',
            r'(\w)\1', r'(?P<q>["\']).*(?P=q)', r'\bsecret\b', '(', '[', '*', r'^.{0,20}$', 'caf\u00e9', r'(?x) a b # c', r'\s$', r'=\s*\Z', '.', r'(?s:.)x',
        ))

    def option(self, name: str, value: str) -> list:
        """Joined, or in two words when the value can't be taken for an option."""
        if name.startswith('--') and (value.startswith('-') or self.maybe(.15)):
            return [f'{name}={value}']
        return [name, value]

    def shared_options(self) -> list:
        """Options that `scan` and the hook both have."""
        rng, out = self.rng, []
        limit = ('0', '1', '2.5', '3', '3.7', '4.5', '5', '7.9', '8', '1e0')
        names = sorted(self.material.plugins)
        for chance, make in (
            (.10, lambda: self.option('--base64-limit', rng.choice(limit))),
            (.10, lambda: self.option('--hex-limit', rng.choice(limit))),
            (.12, lambda: self.option('--disable-plugin', rng.choice(names))),
            (.05, lambda: [w for n in rng.sample(names, rng.randrange(2, len(names) + 1)) for w in ('--disable-plugin', n)]),
            (.10, lambda: self.option('--exclude-lines', self.pattern())),
            (.10, lambda: self.option('--exclude-files', self.pattern())),
            (.10, lambda: self.option('--exclude-secrets', self.pattern())),
            (.04, lambda: self.option('--exclude-secrets', self.pattern()) + self.option('--exclude-secrets', self.pattern())),
            # Public addresses only show without this filter.
            (.05, lambda: self.option('--disable-filter', FILTERS + 'heuristic.is_not_alphanumeric_string')),
            (.12, lambda: self.option('--disable-filter', FILTERS + rng.choice((
                'allowlist.is_line_allowlisted', 'heuristic.is_sequential_string', 'heuristic.is_potential_uuid', 'heuristic.is_likely_id_string',
                'heuristic.is_templated_secret', 'heuristic.is_prefixed_with_dollar_sign', 'heuristic.is_indirect_reference',
                'heuristic.is_lock_file', 'heuristic.is_not_alphanumeric_string', 'heuristic.is_swagger_file', 'heuristic.is_non_text_file',
                'common.is_invalid_file', 'gibberish.should_exclude_secret', 'regex.should_exclude_line', 'nope')))),
            (.25 if self.profile == 'extras' else .01, lambda: self.option('--gibberish-limit', rng.choice(limit))),
            (.10 if self.profile == 'extras' else .01, lambda: self.option('--word-list', rng.choice(('words.txt', *self.paths)))),
            (.03 if self.profile == 'extras' else .01, lambda: self.option('--gibberish-model', 'model.json')),
            (.01, lambda: rng.choice((['--bogus'], ['--base64-limit'], ['--disable-plugin', 'Nope'], ['--base64-limit', '9'], ['--only-verified'],
                                      ['--exclude-lines'], ['--dis', 'x'], ['-h'], ['--version']))),
        ):
            if self.maybe(chance):
                out.append(make())
        if self.custom and self.maybe(.6):
            out += self.custom_options()
        return out

    def scan_options(self) -> list:
        out = []
        for chance, words in ((.15, ['--slim']), (.10, ['--only-allowlisted']), (.35, ['--all-files']), (.02, ['--list-all-plugins']),
                              (.03, ['--force-use-all-plugins'])):
            if self.maybe(chance):
                out.append(words)
        return out

    def some_paths(self, most: int = 3) -> list:
        rng = self.rng

        def one() -> str:
            kind = rng.randrange(12)
            path = rng.choice(self.folders if kind < 3 else self.paths)
            if kind == 3:
                return './' + path
            if kind == 4:
                return rng.choice(self.folders) + '/../' + path
            if kind == 5 and self.maybe(.4):
                return '{cwd}/' + path
            if kind == 6 and self.maybe(.3):
                return rng.choice(('missing', 'sub/missing.py', '', '/etc/hostname', path + '/', path.replace('/', '//')))
            return path
        made = [one() for _ in range(rng.randrange(1, most + 1))]
        return ['./' + p if p.startswith('-') else p for p in made]

    def before(self, root: bool = True) -> list:
        """Options that come before `scan`."""
        rng, out = self.rng, []
        if root and self.maybe(.1):
            out += ['-C', rng.choice((*self.folders, *self.folders, '{cwd}', 'sub/..', 'missing', './' + self.folders[-1]))]
        if self.custom and not self.parallel:
            out += ['-c', '1']
        elif self.maybe(.1):
            cores = rng.choice(('1', '1', '2', '4', '0', '-1'))
            out += rng.choice((['-c', cores], [f'-c{cores}'], [f'--cores={cores}'], ['--cores', cores]))
        # The original's processes mix what they log about custom code.
        if self.maybe(.2) and not (self.custom and self.parallel):
            out.append(rng.choice(('-v', '-vv', '-vvv', '--verbose')))
        return out

    def shuffled(self, options: list, paths: list) -> list:
        self.rng.shuffle(options)
        for option in options:
            if self.maybe(.06) and option and option[0].startswith('--') and '=' not in option[0]:
                # argparse takes any beginning of a name, if only one option has it.
                option[0] = option[0][:self.rng.randrange(4, len(option[0]) + 1)]
        if options and self.maybe(.04):
            options.append(list(self.rng.choice(options)))
        words = [w for option in options for w in option]
        # Then the findings are verified, which fails without a network.
        silent = ['-n'] if self.maybe(.94) else self.rng.choice(([], [], ['--only-verified']))
        # After `--base64-limit` and the like, a path is safe only because each has its value already.
        if self.maybe(.04):
            return [*silent, *words, '--', *paths]
        return [*silent, *paths, *words] if self.maybe(.3) else [*silent, *words, *paths]

    def scan(self, baseline: str = '') -> list:
        options = self.shared_options() + self.scan_options()
        if baseline:
            options.append(self.option('--baseline', baseline))
        return [*self.before(), 'scan', *self.shuffled(options, self.some_paths() if self.maybe(.55) else [])]

    def hook(self, baseline: str = '') -> list:
        options = self.shared_options()
        if self.maybe(.3):
            options.append(['--json'])
        if baseline:
            options.append(self.option('--baseline', baseline))
        before = [w for w in self.before(root=self.maybe(.05)) if not self.custom or w not in ('-c', '1')]
        return [*before, *self.shuffled(options, self.some_paths(6))]

    def string(self) -> tuple:
        rng = self.rng
        text = rng.choice((self.secret, lambda: self.line('')[-1], lambda: rng.choice(self.material.literals), lambda: self.secret() + ' ' + self.secret()))()
        text = text.replace('\0', '')
        if self.maybe(.2):
            return ['scan', *self.shuffled(self.shared_options(), []), '--string'], text + rng.choice(('', '\n', '\r\nmore\n'))
        return [*self.before(False), 'scan', *self.shuffled(self.shared_options(), []), *self.option('--string', text)], ''

    def audit(self, baseline: str, other: str = '') -> tuple:
        """Arguments and answers."""
        rng = self.rng
        kind = rng.randrange(10) if not other else rng.choice((0, 3, 6, 6, 6, 9))
        words = []
        if kind < 3:
            words = ['--stats'] + (['--json'] if self.maybe(.5) else [])
        elif kind < 6:
            words = ['--report'] + rng.choice(([], [], ['--only-real'], ['--only-false']))
        elif kind == 6 and other:
            words = ['--diff']
        answers = ''.join(rng.choice(('y', 'n', 's', 'b', 'q' if self.maybe(.2) else 'n', 'yes', '', 'x', 'Y', ' ')) + '\n' for _ in range(rng.randrange(14)))
        paths = [baseline, other] if '--diff' in words or other and self.maybe(.05) else [baseline]
        verbose = ['-v'] if self.maybe(.05) else []
        return [*verbose, 'audit', *(words + paths if self.maybe(.5) else paths + words)], answers + rng.choice(('', 'q\n', 's\n' * 40))

    def edits(self) -> list:
        """Changes to a baseline, see `edit`."""
        rng = self.rng
        some = lambda: rng.randrange(1000)  # noqa: E731
        out = []
        often = .3 if self.custom else .06
        for chance, make in (
            (.5, lambda: ['label', some(), rng.choice((True, False, None)), rng.choice((2, 3, 10))]),
            (.2, lambda: ['verified', some(), rng.choice((True, False))]),
            (.2, lambda: ['line', some(), rng.choice((0, 1, 2, 5, 1000, None, -1))]),
            (.05, lambda: ['lines', rng.choice((0, 0, 3))]),
            (.2, lambda: ['drop-secret', some()]),
            (.1, lambda: ['drop-file', some()]),
            (.1, lambda: ['rename-file', some(), rng.choice((*self.paths, 'gone.py', './' + self.paths[0], 'sub\\x.py'))]),
            (.1, lambda: ['hash', some(), '%040x' % rng.getrandbits(160)]),
            (.2, lambda: ['drop-plugin', some()]),
            (.1, lambda: ['limit', rng.choice((0, 2, 3.5, 4.5, 8))]),
            (.1, lambda: ['drop-filter', some()]),
            (often, lambda: ['add', 'plugins_used', rng.choice((
                {'name': 'NopeDetector'}, {'name': 'HippoDetector', 'path': 'file://plugin.py'}, {'name': 'AWSKeyDetector', 'limit': 3}, {'name': 'HexHighEntropyString'}, {'name': 'Base64HighEntropyString', 'limit': 9},
                {'name': 'HippoDetector', 'path': 'file://{samples}/simple.py'}, {'name': 'Ant', 'size': 4, 'path': 'file://{samples}/several.py'},
                {'name': 'Ant', 'sise': 4, 'path': 'file://{samples}/several.py'}, {'name': 'X', 'path': 'file://{samples}/simple.py'},
                {'name': 'KeywordDetector', 'keyword_exclude': '(?i)token'}, {'name': 'KeywordDetector', 'keyword_exclude': ''}, {'limit': 3}))]),
            (often, lambda: ['add', 'filters_used', rng.choice((
                {'path': FILTERS + 'heuristic.gone'}, {'path': 'file://filter.py::gone'}, {'path': 'file://filter.py::drop'}, {'path': 'acme_filters.by_secret', 'limit': 3},
                {'path': 'file://{samples}/acme_filters.py::by_line'}, {'path': 'somewhere.gone'}, {'path': FILTERS + 'regex.should_exclude_line', 'pattern': ['x', 'pass']}, *({'path': p} for p in BROKEN_FILTERS),
                {'path': FILTERS + 'regex.should_exclude_secret', 'pattern': 'ab'}, {'path': FILTERS + 'regex.should_exclude_file'},
                {'path': FILTERS + 'common.is_baseline_file', 'filename': self.paths[0]}, {'path': FILTERS + 'gibberish.should_exclude_secret', 'limit': 3.7}))]),
            (.05, lambda: ['set', 'version', rng.choice(('1.0.3', '1.1.0', '1.4.0', '1.5.1', '2.0.0'))]),
            (.05, lambda: ['unset', rng.choice(('version', 'generated_at', 'filters_used', 'plugins_used', 'results'))]),
            (.05, lambda: ['set', 'note', {'a': [1, None, 'x']}]),
            (.25, lambda: ['old', rng.choice(('0.11.0', '0.12.0', '0.13.1', '0.14.3')), rng.choice((None, r'.*\.md$', '^sub/')),
                           rng.choice((None, 'password', '^x')), self.maybe(.5)]),
        ):
            if self.maybe(chance):
                out.append(make())
        return out

    def case(self) -> dict:
        rng = self.rng
        steps = self.tree()
        kind = rng.random()
        words = [w[at:at + 5] for w in self.used[:20] for at in (0, 3) if len(w) > at + 3 and '\n' not in w] + ['secret', 'abc', '']
        runs = []
        save = 'b.json' if self.maybe(.8) else rng.choice(('.secrets.baseline', 'sub.json'))
        if kind < .40:
            runs = [['run', MAIN, self.scan(), '', None]]
        elif kind < .48:
            runs = [['run', MAIN, *self.string(), None]]
        elif kind < .58:
            runs = [['run', HOOK, self.hook(), '', None]]
        elif kind < .82:
            # A baseline the original made, perhaps edited.
            made = [*(['-c', '1'] if self.custom else []), 'scan', '-n', *(['--slim'] if self.maybe(.1) else []), *(['--all-files'] if self.maybe(.6) else []),
                    *(w for option in (self.shared_options() if self.maybe(.7 if self.custom else .4) else []) for w in option)]
            runs = [['make', save, made]]
            if self.maybe(.6):
                runs.append(['edit', save, self.edits()])
            other = ''
            if self.maybe(.3):
                other = 'c.json'
                runs += [*(self.change() if self.maybe(.5) else []), ['make', other, ['-c', '1', 'scan', '-n', '--all-files', *(w for option in (self.custom_options() if self.custom else []) for w in option)]]]
                if self.maybe(.4):
                    runs.append(['edit', other, self.edits()])
            if self.maybe(.5):
                runs += self.change()
            runs.append(['git', 'add', '-A'])
            choice = rng.random()
            if choice < .35:
                runs.append(['run', MAIN, self.scan(save), '', None])
            elif choice < .65:
                runs.append(['run', HOOK, self.hook(save), '', None])
            else:
                runs.append(['run', MAIN, *self.audit(save, other), None])
        else:
            runs = [['run', MAIN, [*(['-c', '1'] if self.custom or self.maybe(.1) else []), 'scan', '-n', *(['--all-files'] if self.maybe(.5) else []),
                                  *(w for option in (self.custom_options() if self.custom else []) for w in option)], '', save],
                    ['git', 'add', '-A']]
            for _ in range(rng.randrange(2, 7)):
                choice = rng.random()
                if choice < .3:
                    runs += self.change()
                elif choice < .5:
                    runs.append(['run', MAIN, self.scan(save), '', None])
                elif choice < .75:
                    runs.append(['run', MAIN, *self.audit(save), None])
                    if self.maybe(.7):
                        runs.append(['git', 'add', '-A'])
                else:
                    runs.append(['run', HOOK, self.hook(save), '', None])
        every = [w for step in runs for w in (step[2] if step[0] in ('run', 'make') else [])]
        if any('words.txt' in w for w in every):
            steps.append(['write', 'words.txt', '\n'.join(rng.sample(words, min(len(words), rng.randrange(8)))) + '\n'])
        if any('model.json' in w for w in every):
            steps.append(['write', 'model.json', self.model()])
        return {'profile': self.profile, 'steps': steps + runs, 'guarded': self.maybe(.1)}

    def model(self) -> str:
        try:
            from gibberish_detector import serializer
            from gibberish_detector import trainer
        except ImportError:
            return '{}'
        words = self.rng.choices((*WORDS, 'the', 'quick', 'brown', 'fox', 'hello', 'world'), k=40)
        return serializer.serialize(trainer.train_on_content(' '.join(words), string.ascii_lowercase))


def edit(text: str, changes: list) -> str:
    """A baseline with changes. Numbers pick an entry, wrapping around, so they always mean something."""
    try:
        base = json.loads(text)
    except ValueError:
        return text
    for op, *args in changes:
        results = base.get('results') or {}
        secrets = [s for found in results.values() for s in found]
        pick = secrets[args[0] % len(secrets)] if secrets and isinstance(args[0], int) else {}
        names = sorted(results)
        if op == 'label':
            for at in range(args[0] % args[2], len(secrets), args[2]):
                secrets[at].pop('is_secret', None)
                if args[1] is not None:
                    secrets[at]['is_secret'] = args[1]
        elif op == 'verified':
            pick['is_verified'] = args[1]
        elif op == 'line':
            pick.pop('line_number', None)
            if args[1] is not None:
                pick['line_number'] = args[1]
        elif op == 'lines':
            for secret in secrets:
                secret['line_number'] = args[0]
        elif op == 'hash':
            pick['hashed_secret'] = args[1]
        elif op == 'drop-secret':
            for found in results.values():
                found[:] = [s for s in found if s is not pick]
        elif op == 'drop-file' and names:
            del results[names[args[0] % len(names)]]
        elif op == 'rename-file' and names:
            results[args[1]] = results.pop(names[args[0] % len(names)])
        elif op == 'drop-plugin' and base.get('plugins_used'):
            del base['plugins_used'][args[0] % len(base['plugins_used'])]
        elif op == 'drop-filter' and base.get('filters_used'):
            del base['filters_used'][args[0] % len(base['filters_used'])]
        elif op == 'limit':
            for plugin in base.get('plugins_used', []):
                if 'limit' in plugin:
                    plugin['limit'] = args[0]
        elif op == 'add':
            if isinstance(base.get(args[0]), list):
                base[args[0]].append(args[1])
        elif op == 'set':
            base[args[0]] = args[1]
        elif op == 'unset':
            base.pop(args[0], None)
        elif op == 'old':
            base['version'] = args[0]
            base.pop('filters_used', None)
            base['exclude'] = {'files': args[1], 'lines': args[2]}
            base['word_list'] = {'file': None, 'hash': None}
            if args[3]:
                base['custom_plugin_paths'] = []
            for plugin in base.get('plugins_used', []):
                old = {'Base64HighEntropyString': 'base64_limit', 'HexHighEntropyString': 'hex_limit'}.get(plugin.get('name'))
                if old and 'limit' in plugin and args[0] < '0.12':
                    plugin[old] = plugin.pop('limit')
    return json.dumps(base, indent=2) + '\n'
