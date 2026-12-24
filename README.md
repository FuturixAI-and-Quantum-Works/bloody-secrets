# detect-secrets in Blood

A rewrite of [Yelp/detect-secrets](https://github.com/Yelp/detect-secrets) 1.5.0 in
[Blood](https://github.com/anomalyco/blood). The goal is the same output, much faster.

**Status: the command line is complete.** `scan`, `audit` and the hook work, with live verification and with
custom Python plugins and filters. Most of what the port can't do ends with exit status 70 and a message, and a
few rare differences are silent. Both are listed under [known gaps](docs/PARITY.md#known-gaps). `import detect_secrets` from Python isn't
possible yet.

Custom plugins and filters need Python 3.8 or newer, and verification needs `curl`. Nothing else has to be
installed, apart from `git` for listing files.

## Speed

On an idle machine with 8 cores and 16 threads, without verification:

| Scenario | Python | Blood | Speedup |
|---|---|---|---|
| Django, one worker | 111.6 s | 50 ms | 2,200x |
| Django, one worker per CPU | 11.8 s | 10.8 ms | 1,090x |
| Pre-commit hook, one file | 136 ms | 0.59 ms | 230x |
| One string | 128 ms | 0.58 ms | 220x |
| `--version` | 116 ms | 0.49 ms | 240x |
| The detect-secrets repository | 458 ms | 3.3 ms | 140x |

[How this was measured](docs/PLAN.md#performance)

## Get started

You need Blood 0.0.19, `clang-19`, `lld-19`, `hyperfine` and Python 3.12. Then:

```sh
export PATH="$HOME/.blood/bin:$PATH" BLOOD_CC=clang-19
tools/setup.sh          # Python references and the Django corpus
blood check && blood test
tools/parity.py         # what matches the reference so far
```

## Verification sends secrets out

Without `-n` (`--no-verify`), the program sends the secrets it finds to the services they belong to, such as
AWS, Slack or Stripe, to check whether they still work. The original does the same. This needs `curl`.

## Commands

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

- [docs/PLAN.md](docs/PLAN.md): performance, module map and order of work
- [docs/PARITY.md](docs/PARITY.md): what "the same" means, and the traps found so far

Licensed under Apache 2.0, like the original.
