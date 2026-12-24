# bloody-secrets

[Yelp's detect-secrets](https://github.com/Yelp/detect-secrets) 1.5.0 with a native scanner. It has the same
modules, functions, commands and results, and takes far less time on large files and repositories.

<!-- BEGIN: not on PyPI yet
This file is also the package's page on PyPI. In the release commit for the first upload there, replace everything from
BEGIN to END with the two commands `pip uninstall detect-secrets` and `pip install bloody-secrets`, and remove the line
about PyPI from the main README. Not earlier: only the first upload reserves the name. -->
**This package isn't on PyPI yet, and anything there with the name `bloody-secrets` isn't ours.** Install the wheel from
the [release on GitHub](https://github.com/FuturixAI-and-Quantum-Works/bloody-secrets/releases):

```sh
version=0.3.0 system=manylinux_2_17_x86_64.manylinux2014_x86_64
wheel=https://github.com/FuturixAI-and-Quantum-Works/bloody-secrets/releases/download/v$version/bloody_secrets-$version-py3-none-$system.whl
pip uninstall detect-secrets
pip install "$wheel"
pip install "bloody-secrets[gibberish,word_list] @ $wheel"     # instead, with the extras
```

The wheels start with v0.3.0. [The table](https://github.com/FuturixAI-and-Quantum-Works/bloody-secrets#python-package) says what to
put for `system` on ARM, Alpine and Macs, and how to build a wheel yourself.
<!-- END: not on PyPI yet -->

```python
from detect_secrets import SecretsCollection
from detect_secrets.settings import default_settings

secrets = SecretsCollection()
with default_settings():
    secrets.scan_files('app.py', 'settings.yaml')
print(secrets.json())
```

The import name is still `detect_secrets`, and the commands are still `detect-secrets` and `detect-secrets-hook`.
The extras `gibberish` and `word_list` work as they do in the original.

> **Warning:** As in the original, the commands send the secrets they find to the services they belong to, such as AWS or Slack,
> to check whether they still work. Pass `-n` to prevent that. In Python, `default_settings()` doesn't do it, but
> settings with the filter `is_ignored_due_to_verification_policies` do, and most baselines have it.

## Don't install both

This package and `detect-secrets` put their files in the same place. If both are installed, the last one wins, and
uninstalling either breaks the other. `import detect_secrets` warns about it. To repair it, uninstall both and
install the one you want.

## When it is fast

The package holds the original's Python code and replaces its scan functions. They use the native scanner when it
gives the same answer, and the original's code otherwise. `bloody_secrets.status()` counts both, with reasons.

- **All native:** scans with the original's own plugins and filters.
- **Partly native:** scans of files with custom plugins or filters, with verification, and of diffs.
- **The original's speed:** when something in `detect_secrets` is replaced, as mocks do, when its log shows `INFO`
  messages, when file names aren't text, and with a PyYAML other than 6.0.x. The `gibberish` extra needs Python 3.12 or
  newer to be fast.

Set `BLOODY_SECRETS_PYTHON=1` to always use the original's code in Python.

## Supported systems

Python 3.8 or newer. The wheels list the systems they are for. On x86-64, the library needs a processor with
AVX2, and on others `import detect_secrets` works at the original's speed.

There is no source distribution, because building needs a compiler that pip can't install.

## Licence

This project's own work is under the MIT licence. Yelp's files stay under the Apache License 2.0. The wheel contains
both, and the notices. This project is not affiliated with Yelp.
The source is at [FuturixAI-and-Quantum-Works/bloody-secrets](https://github.com/FuturixAI-and-Quantum-Works/bloody-secrets),
with the [known differences](https://github.com/FuturixAI-and-Quantum-Works/bloody-secrets/blob/main/docs/PARITY.md#python-package).
