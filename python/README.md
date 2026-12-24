# bloody-secrets

[Yelp's detect-secrets](https://github.com/Yelp/detect-secrets) 1.5.0 with a native scanner. It has the same
modules, functions, commands and results, and takes far less time on large files and repositories.

It isn't on PyPI yet. Install the wheel for your system from the [release](https://github.com/FuturixAI-and-Quantum-Works/bloody-secrets/releases):

```sh
version=0.3.0 system=manylinux_2_17_x86_64.manylinux2014_x86_64
pip uninstall detect-secrets           # both use the same folder, so never install both
pip install "https://github.com/FuturixAI-and-Quantum-Works/bloody-secrets/releases/download/v$version/bloody_secrets-$version-py3-none-$system.whl"
```

| System | End of the wheel's name |
|---|---|
| Linux on x86-64 | `manylinux_2_17_x86_64.manylinux2014_x86_64.whl` |
| Linux on 64-bit ARM | `manylinux_2_17_aarch64.manylinux2014_aarch64.whl` |
| Alpine on x86-64 | `musllinux_1_2_x86_64.whl` |
| Alpine on 64-bit ARM | `musllinux_1_2_aarch64.whl` |
| Macs with Apple silicon | `macosx_11_0_arm64.whl` |

To check a download, compare it with `SHA256SUMS` from the same release. You can also
[build the wheel yourself](https://github.com/FuturixAI-and-Quantum-Works/bloody-secrets#python-package).

```python
from detect_secrets import SecretsCollection
from detect_secrets.settings import default_settings

secrets = SecretsCollection()
with default_settings():
    secrets.scan_files('app.py', 'settings.yaml')
print(secrets.json())
```

The import name is still `detect_secrets`, and the commands are still `detect-secrets` and `detect-secrets-hook`.
The extras `bloody-secrets[gibberish]` and `bloody-secrets[word_list]` work as they do in the original.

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
