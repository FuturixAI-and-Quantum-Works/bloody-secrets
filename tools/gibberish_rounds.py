#!/usr/bin/env python3
"""Check which gibberish models the original merges, and in what order, for each way to run it.

Run with .venv-extras/bin/python tools/gibberish_rounds.py. This is what the callers of
`detect_secrets.filters.Filters.new` have to put in `Inputs.gibberish_models`.
"""
import json
import os
import random
import subprocess
import sys
import tempfile
from pathlib import Path

from refenv import check_reference
from refenv import MAC

# `(command, models in the order they are merged)`. B is the built-in model, C and D are custom.
FLOWS = [
    ('main scan -n a.py', 'B'),
    ('main scan -n one', 'B'),
    ('main scan -n a.py b.py', 'BB'),
    ('main -c 1 scan -n a.py b.py', 'BB'),
    ('main scan -n --gibberish-limit 3 a.py b.py', 'BB'),
    ('main scan -n --gibberish-model C a.py', 'C'),
    ('main scan -n --gibberish-model C a.py b.py', 'CC'),
    ('main scan -n --baseline base-B a.py', 'BB'),
    ('main scan -n --baseline base-B a.py b.py', 'BBB'),
    ('main scan -n --baseline base-B --force-use-all-plugins a.py', 'BB'),
    ('main scan -n --baseline base-B --gibberish-model D a.py', 'BD'),
    ('main scan -n --baseline base-B --gibberish-model D a.py b.py', 'BDD'),
    ('main scan -n --baseline base-C a.py', 'CB'),
    ('main scan -n --baseline base-C a.py b.py', 'CBB'),
    ('main scan -n --baseline base-C --gibberish-model D a.py b.py', 'CDD'),
    ('main scan -n --baseline base-none a.py', 'B'),
    ('main scan -n --baseline base-none a.py b.py', 'BB'),
    ('main scan -n --only-allowlisted a.py b.py', 'B'),
    ('main scan -n --baseline base-B --only-allowlisted a.py b.py', 'BB'),
    ('main scan -n --string xk29fjq_Zmvop', 'B'),
    ('main scan -n --gibberish-model C --string xk29fjq_Zmvop', 'C'),
    ('main scan -n --baseline base-B --string xk29fjq_Zmvop', 'BB'),
    ('hook -n a.py b.py', 'B'),
    ('hook -n --gibberish-model C a.py b.py', 'C'),
    ('hook -n --baseline base-B a.py b.py', 'BB'),
    ('hook -n --baseline base-C a.py b.py', 'CB'),
    ('hook -n --baseline base-C --gibberish-model D a.py b.py', 'CD'),
    ('hook -n --baseline base-none a.py b.py', 'B'),
    # Audit never runs the filter.
    ('main audit --report base-C', ''),
    ('main audit --stats base-C', ''),
    ('main audit --diff base-B base-C', ''),
]


def watch(log):
    """Notes what the model is made of whenever the filter of the original uses it."""
    from gibberish_detector import detector
    from gibberish_detector.model import Model
    from detect_secrets.filters import gibberish
    real_initialize, real_update, real_init = gibberish.initialize, Model.update, detector.Detector.__init__
    current = []

    def initialize(model_path=None, limit=3.7):
        current[:] = [model_path or 'B']
        real_initialize(model_path, limit)

    def update(self, other):
        self.merged = getattr(self, 'merged', '') + current[0]
        real_update(self, other)

    # The names matter: the caller passes keywords, and a filter that raises TypeError is skipped.
    def init(self, model, threshold):
        with open(log, 'a') as file:
            file.write(model.merged + '\n')
        real_init(self, model, threshold)

    gibberish.initialize, Model.update, detector.Detector.__init__ = initialize, update, init


def child(log, which, argv):
    os.environ['ROUNDS_LOG'] = log
    watch(log)
    if which == 'hook':
        from detect_secrets.pre_commit_hook import main as run
    else:
        from detect_secrets.main import main as run
    return run(argv)


def main():
    check_reference()
    # Nothing here should verify a secret, but make sure that it couldn't.
    env = dict(os.environ)
    for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy'):
        env[name] = 'http://127.0.0.1:9'
    rng = random.Random(1)
    letters = 'abcdefghijklmnopqrstuvwxyz'
    wrong = 0
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)

        def run(command):
            log = root / 'log'
            log.write_text('')
            result = subprocess.run(
                [sys.executable, Path(__file__).resolve(), '--child', log, *command.split()],
                cwd=root, env=env, capture_output=True, text=True,
                input='q\n',  # `audit --diff` asks what to do
            )
            return result, sorted(set(log.read_text().split()))

        (root / 'one').mkdir()
        for name in ('a.py', 'b.py', 'one/a.py'):
            (root / name).write_text('password = "xk29fjq_Zmvop"\npassword = "xk29fjq_Zmvop"  # pragma: allowlist secret\n')
        for name in 'CD':
            counts = {a: {b: rng.randint(20, 99) for b in letters} for a in letters}
            (root / name).write_text(json.dumps({'charset': letters, 'ngram_size': 2, 'counts': counts}))
        subprocess.run('git init -q . && git add .', cwd=root, shell=True, check=True)
        saved = {
            'base-B': run('main scan -n a.py b.py')[0].stdout,
            'base-C': run('main scan -n --gibberish-model C a.py b.py')[0].stdout,
        }
        plain = json.loads(saved['base-B'])
        plain['filters_used'] = [f for f in plain['filters_used'] if 'gibberish' not in f['path']]
        saved['base-none'] = json.dumps(plain)
        for command, expected in FLOWS:
            if MAC and ' a.py b.py' in command and command.startswith('main') and '--only' not in command:
                # Worker processes start afresh there.
                expected = expected[-1:]
            for name, text in saved.items():
                (root / name).write_text(text)
            result, merged = run(command)
            ok = merged == ([expected] if expected else []) and 'Traceback' not in result.stderr
            # The hook exits with 1 for a secret and 3 for a changed baseline.
            ok = ok and result.returncode in ((0, 1, 3) if command.startswith('hook') else (0,))
            wrong += not ok
            print(f"{'ok  ' if ok else 'FAIL'} {expected or '-':4} {command}" + ('' if ok else f' gave {merged} {result.stderr[-300:]}'))
    print(f'{len(FLOWS)} flows, {wrong} wrong')
    return 1 if wrong else 0


if __name__ == '__mp_main__':
    # A worker process on a Mac, which knows nothing of `child`.
    watch(os.environ['ROUNDS_LOG'])
if __name__ == '__main__':
    if sys.argv[1:2] == ['--child']:
        log, which, argv = sys.argv[2], sys.argv[3], sys.argv[4:]
        sys.argv = [which, *argv]
        sys.exit(child(log, which, argv))
    sys.exit(main())
