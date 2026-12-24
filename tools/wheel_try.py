#!/usr/bin/env python3
"""Tries an installed bloody-secrets on whatever system this is: `PYTHON tools/wheel_try.py`.

The library has to load and find a secret, also in processes that Python starts, and so do the two commands.
"""
import os
import platform
import subprocess
import sys
import tempfile
import warnings


def main() -> None:
    # A library that doesn't load only leads to a warning.
    warnings.filterwarnings('error', message='.*bloody.secrets')
    import bloody_secrets
    from detect_secrets import SecretsCollection
    from detect_secrets.core.scan import scan_line
    from detect_secrets.settings import default_settings

    with tempfile.TemporaryDirectory() as folder:
        os.chdir(folder)
        for name in 'a.py', 'b.py':
            with open(name, 'w') as f:
                f.write("password = 'Xk9vQ2mZ7rTp4LwB'\n")
        with default_settings():
            found = SecretsCollection()
            found.scan_files('a.py', 'b.py')
            assert found.files == {'a.py', 'b.py'}, found.files
            assert any(s.type == 'Secret Keyword' for s in scan_line("password = 'Xk9vQ2mZ7rTp4LwB'"))
        status = bloody_secrets.status()
        assert status['native'] == 2 and not status['python'], status

        bin = os.path.dirname(sys.executable)
        scan = subprocess.run([os.path.join(bin, 'detect-secrets'), 'scan', '-n', 'a.py'], stdout=subprocess.PIPE, check=True)
        assert b'"Secret Keyword"' in scan.stdout
        hook = subprocess.run([os.path.join(bin, 'detect-secrets-hook'), '-n', 'a.py'], stdout=subprocess.DEVNULL)
        assert hook.returncode == 1, hook.returncode
        os.chdir('/')
    print(f'bloody-secrets {bloody_secrets.__version__}: fine with Python {platform.python_version()} on {platform.platform()}')


if __name__ == '__main__':
    main()
