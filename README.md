# bloody-secrets

A native rewrite of [Yelp/detect-secrets](https://github.com/Yelp/detect-secrets) 1.5.0, written in
[Blood](https://github.com/anomalyco/blood). It takes the same command lines, reads and writes the same
baselines, and gives the same output, up to 2,200 times faster (v0.1.0 on Linux). The commands keep their
names, `detect-secrets` and `detect-secrets-hook`, so it can take the original's place.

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

- **The ARM and macOS downloads start with the release after v0.1.0.** Until then, only x86-64 Linux has them.
- **Alpine, or a Linux older than Ubuntu 22.04 or Debian 12:** add `-static` to the name. The plain one fails there,
  with `not found` on Alpine and ``version `GLIBC_...' not found`` on old systems. Static programs run anywhere and
  start a little faster, so they are also a fine choice for a hook alone. Scans take longer with them.
- **macOS blocks a program you downloaded with a browser**, because these aren't notarised by Apple. `curl` avoids
  that; otherwise run `xattr -d com.apple.quarantine` on both programs.
- **`gibberish` and `word_list`:** the `bloody-secrets-extras-...` archives behave like the original with both
  extras installed. As there, that changes the results of ordinary scans too.

The scanner needs `git` to be installed. Custom plugins and filters need Python 3.8 or newer, and verification
needs `curl`.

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
- `import detect_secrets` from Python isn't possible yet.
- Windows isn't supported. Linux on x86-64 and ARM, and macOS on ARM, are compared on every change.

## Speed

On an idle machine with 8 cores and 16 threads, without verification. This is the glibc build of v0.1.0 against
Python:

| Scenario | Python | glibc build of v0.1.0 | Speedup |
|---|---|---|---|
| Django, one worker | 111.6 s | 50 ms | 2,200x |
| Django, one worker per CPU | 11.8 s | 10.8 ms | 1,090x |
| Pre-commit hook, one file | 136 ms | 0.59 ms | 230x |
| One string | 128 ms | 0.58 ms | 220x |
| `--version` | 116 ms | 0.49 ms | 240x |
| The detect-secrets repository | 458 ms | 3.3 ms | 140x |

Both builds have become faster since. They were timed together, but not yet against Python:

| Scenario | glibc build, the default | Static build |
|---|---|---|
| Django, one worker | 48.6 ms | 51.3 ms |
| Django, one worker per CPU | 10.0 ms | 12.2 ms |
| Pre-commit hook, one file | 0.57 ms | 0.34 ms |
| One string | 0.57 ms | 0.36 ms |
| `--version` | 0.45 ms | 0.22 ms |
| The detect-secrets repository | 3.1 ms | 4.1 ms |

[How this was measured](docs/PLAN.md#performance)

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
| `tools/bench.py` | Time both programs |
| `tools/release.sh` | Build, compare and pack a release for this machine |

- [docs/PLAN.md](docs/PLAN.md): performance, module map and order of work
- [docs/PARITY.md](docs/PARITY.md): what "the same" means, and the traps found so far

## Licence

This project's own work is under the [MIT licence](LICENSE). It is a port of Yelp's detect-secrets and contains
some of its files, and those parts stay under the [Apache License 2.0](licenses/detect-secrets.txt). See the
[third-party notices](THIRD-PARTY-NOTICES.md). This project is not affiliated with Yelp.
