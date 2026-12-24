# bloody-secrets

A native rewrite of [Yelp/detect-secrets](https://github.com/Yelp/detect-secrets) 1.5.0, written in
[Blood](https://github.com/anomalyco/blood). It takes the same command lines, reads and writes the same
baselines, and gives the same output. The commands keep their names, `detect-secrets` and `detect-secrets-hook`, so
it can take the original's place.

It is up to 2,300 times faster: that is a scan of Django with one worker in both programs. With one worker per CPU,
on 16 threads, it is about 1,150 times faster, and for small jobs such as a hook about 150 to 250 times. A scan that
finds very many secrets gains least, about 50 times. [All the figures](#speed)

> [!WARNING]
> Without `-n` (`--no-verify`), the program sends the secrets it finds to the services they belong to, such as
> AWS, Slack or Stripe, to check whether they still work. The original does the same.

## Install

```sh
name=bloody-secrets-x86_64-linux     # or bloody-secrets-aarch64-linux, or bloody-secrets-aarch64-macos
curl -fsSLO "https://github.com/FuturixAI-and-Quantum-Works/bloody-secrets/releases/latest/download/$name.tar.gz"
tar xzf "$name.tar.gz"
sudo mkdir -p /usr/local/bin         # a new Mac has none
sudo install "$name/detect-secrets" "$name/detect-secrets-hook" /usr/local/bin/
```

| Name | For |
|---|---|
| `x86_64-linux` | Linux on Intel and AMD processors with AVX2, most since 2013 |
| `aarch64-linux` | Linux on 64-bit ARM, from the Raspberry Pi 4 to AWS Graviton |
| `aarch64-macos` | Macs with Apple silicon, macOS 15 or newer. There is no version for Intel Macs |

- **Alpine, or a Linux older than Ubuntu 22.04 or Debian 12:** add `-static` to the name. The plain one fails there,
  with `not found` on Alpine and ``version `GLIBC_...' not found`` on old systems. Static programs run anywhere and
  start a little faster, so they are also a fine choice for a hook alone. Scans take longer with them.
- **macOS blocks a program you downloaded with a browser**, because these aren't notarised by Apple. `curl` avoids
  that; otherwise run `xattr -d com.apple.quarantine` on both programs.
- **`gibberish` and `word_list`:** the `bloody-secrets-extras-...` archives behave like the original with both
  extras installed. As there, that changes the results of ordinary scans too.

The scanner needs `git` to be installed. Custom plugins and filters need Python 3.8 or newer, and verification
needs `curl`.

### Python package

The wheel has the commands and `import detect_secrets`, with the same modules, functions and results as the original.
Install the wheel from the [release](https://github.com/FuturixAI-and-Quantum-Works/bloody-secrets/releases):

<!-- The release commit of v0.3.0 removes the first line, and the first upload to PyPI the second. -->
- **The wheels come with v0.3.0.** Until then, build one as described below.
- **The package isn't on PyPI yet.** Anything there with the name `bloody-secrets` isn't ours.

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

Or build it for your machine, after the [setup](#develop), and install that:

```sh
tools/wheel.py                         # --musl for Alpine
pip install dist/bloody_secrets-*.whl
```

[Its own page](python/README.md) says when it is fast, and when it runs the original's Python code instead.

## Use

```sh
detect-secrets scan -n > .secrets.baseline     # record what is there now
detect-secrets audit .secrets.baseline         # say which of it is real
detect-secrets-hook -n --baseline .secrets.baseline $(git diff --staged --name-only)
```

With [pre-commit](https://pre-commit.com), once the hook is installed:

```yaml
repos:
  - repo: local
    hooks:
      - id: detect-secrets
        name: Detect secrets
        entry: detect-secrets-hook
        args: [-n, --baseline, .secrets.baseline]
        language: system
```

The [original's documentation](https://github.com/Yelp/detect-secrets#readme) covers everything else on the
command line.

## Same as the original?

Every change is compared with the original: its output, exit status, baselines, logs and requests, on fixed cases
and on hundreds of thousands of random ones. The command line is complete, but a few things differ:

- Most of what the port can't do ends with exit status 70 and a message. A few rare differences are silent. Both
  are listed under [known gaps](docs/PARITY.md#known-gaps).
- The Python package runs the original's code where the native scanner can't give the same answer. The few
  differences are [listed too](docs/PARITY.md#python-package).
- Windows isn't supported. Linux on x86-64 and ARM, and macOS on ARM, are compared on every change.

## Speed

Without verification, on Linux. The numbers with an `x` say how many times as fast as Python each build is:

| Scenario | Python | glibc, the default | | Static | |
|---|---|---|---|---|---|
| Django, one worker | 112.9 s | 48.2 ms | 2,330x | 50.1 ms | 2,250x |
| Django, one worker per CPU | 11.8 s | 10.1 ms | 1,170x | 11.9 ms | 990x |
| The detect-secrets repository | 458 ms | 2.99 ms | 150x | 3.79 ms | 120x |
| Pre-commit hook, one file | 138 ms | 0.59 ms | 230x | 0.33 ms | 410x |
| One string | 129 ms | 0.58 ms | 220x | 0.34 ms | 380x |
| `--version` | 115 ms | 0.47 ms | 240x | 0.22 ms | 530x |
| 160,000 secrets in 3,000 files, one worker | 22.0 s | 232 ms | 95x | 262 ms | 84x |
| 160,000 secrets in 3,000 files, one worker per CPU | 3.5 s | 73 ms | 48x | 103 ms | 34x |

- **This is the code of b613646, which will be the release after v0.2.0.** v0.2.0 is slower when a scan finds very
  many secrets.
- **The machine** was idle and has an Intel Xeon 6975P-C with 8 cores and 16 threads. Python is 3.12.3.
- **Times are medians**, and the large factors are rounded down. Python scanned Django once in each of three rounds.
- **The static build** is about 1,000 times as fast as Python on Django with one worker per CPU.

[How this was measured](docs/PLAN.md#performance), and [the same from Python](docs/PLAN.md#python-package)

## Develop

You need Ubuntu 24.04 with its Python 3.12, Blood 0.0.19, `clang-19`, `lld-19` and `hyperfine`. On a Mac,
`tools/ci_setup.sh` fetches all that, using Homebrew, and `BLOOD_CC` is `clang`. Then:

```sh
export PATH="$HOME/.blood/bin:$PATH" BLOOD_CC=clang-19
tools/setup.sh          # the original at the pinned commit, and Django to scan
blood check && blood test
tools/parity.py         # compare with the original
```

[AGENTS.md](AGENTS.md) has the rules for changes. To release, set `version` in `package.blood` and push the tag
`v` plus that version. Running the release workflow by hand does everything but publish.

| Command | Use |
|---|---|
| `blood build detect_secrets.main -o build/detect-secrets` | Build the scanner (`detect_secrets.extras.main` with extras) |
| `blood build detect_secrets.pre_commit_hook.main -o build/detect-secrets-hook` | Build the hook |
| `tools/parity.py -k scan/yaml --show` | Compare some cases and print differences |
| `tools/parity.py --profile extras` | Compare with `gibberish` and `word_list` installed |
| `.venv-extras/bin/python tools/regex_gate.py` | Compare Blood's regex engine with Python's `re` |
| `tools/python_gate.py --quick` | Compare runs with custom plugins and filters |
| `.venv-plain/bin/python tools/verify_gate.py --programs` | Compare verification, against a fake server and with no other network |
| `tools/fuzz.py --minutes 10 --seed 7` | Compare random runs of both programs and shrink what differs |
| `tools/fuzz.py --upstream` | Compare runs made of the inputs of upstream's tests |
| `tools/no_c_gate.py` | Check that nothing we ship is written in C |
| `tools/bench.py` | Time both programs |
| `tools/wheel.py` | Build the Python package for this machine |
| `tools/api_changes.py --ours PYTHON` | Compare what every pair of settings changes does to a running scan |
| `tools/wheel_check.sh` | Build the Python package, install it and compare it with the original, as CI does |
| `tools/api_suite.py --python PYTHON` | Run upstream's own tests against the installed wheel, as they are and without their log mock |
| `.venv-extras/bin/python tools/api_gate.py --ours PYTHON` | Compare random Python programs |
| `PYTHON tools/api_host.py` | Check memory, `fork`, threads and traps |
| `tools/bench.py --api PYTHON` | Time `import detect_secrets` |
| `tools/release.sh` | Build, compare and pack a release for this machine |

- [docs/PLAN.md](docs/PLAN.md): performance, module map and order of work
- [docs/PARITY.md](docs/PARITY.md): what "the same" means, and the traps found so far

## Licence

This project's own work is under the [MIT licence](LICENSE). It is a port of Yelp's detect-secrets and contains
some of its files, and those parts stay under the [Apache License 2.0](licenses/detect-secrets.txt). See the
[third-party notices](THIRD-PARTY-NOTICES.md). This project is not affiliated with Yelp.
