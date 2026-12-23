# detect-secrets in Blood

A rewrite of [Yelp/detect-secrets](https://github.com/Yelp/detect-secrets) 1.5.0 in
[Blood](https://github.com/anomalyco/blood). The goal is the same output, much faster.

**Status: set up, not ported.** Only `--version` works. Every other command line exits 70.

## Get started

You need Blood 0.0.19, `clang-19`, `lld-19`, `hyperfine` and Python 3.12. Then:

```sh
export PATH="$HOME/.blood/bin:$PATH" BLOOD_CC=clang-19
tools/setup.sh          # Python references and the Django corpus
blood check && blood test
tools/parity.py         # what matches the reference so far
```

## Commands

| Command | Use |
|---|---|
| `blood build detect_secrets.main -o build/detect-secrets` | Build the scanner (`detect_secrets.extras.main` with extras) |
| `blood build detect_secrets.pre_commit_hook.main -o build/detect-secrets-hook` | Build the hook |
| `tools/parity.py -k scan/yaml --show` | Compare some cases and print differences |
| `tools/parity.py --profile extras` | Compare with `gibberish` and `word_list` installed |
| `.venv-extras/bin/python tools/regex_gate.py` | Compare Blood's regex engine with Python's `re` |
| `tools/bench.py` | Time both programs |

- [docs/PLAN.md](docs/PLAN.md): order of work, module map and performance target
- [docs/PARITY.md](docs/PARITY.md): what "the same" means, and the traps found so far

Licensed under Apache 2.0, like the original.
