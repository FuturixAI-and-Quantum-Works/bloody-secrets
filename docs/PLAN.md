# Plan

## Performance target

Measured on a 16-core Xeon 6975P. `tools/bench.py` prints the current table.

| Scenario | Python | 1000x means | Floor on this machine |
|---|---|---|---|
| `--version` | 116 ms | 0.12 ms | 0.37 ms to start any process |
| Django, 16 cores | 13.9 s | 13.9 ms | 10.5 ms to walk and read the files |
| Django, one core | 113.5 s | 113 ms | 24 ms to walk and read the files |

Django 5.1 is 6,815 files and 44 MB. The floors are an empty Blood program and `bgrep` searching for
text that isn't there. `bgrep` with the keyword list, a fair stand-in for a first pass, takes 14.3 ms
on 16 cores and 63 ms on one.

So:

- **1000x is a realistic goal for one core on a large tree**, with about 50 ms for everything beyond
  the first pass.
- **With all cores on both sides**, 1000x leaves about 3 ms beyond reading the files. Expect to land
  below it.
- **For a small scan or a hook run it is impossible.** Starting a process caps it
  between 300x and 400x. `--version` is at 302x now.

## Pipeline

```
bytes -> decode, newlines -> transform (INI, YAML) -> Detectors.scan -> hits -> Filters -> secrets
```

- **Detect first, filter second.** Upstream filters each line before running its rules. Filters have no
  side effects, so running them only on lines with a hit gives the same answer.
- **A hit is a range in a line**, so finding a secret copies nothing.
- **Shared state is read-only.** `Detectors` and `Filters` are shared by every worker. Each worker owns
  its `Work`, which also holds the regexes it has compiled so far.

| Folder | Holds | I/O |
|---|---|---|
| `src/model` | Shared types | no |
| `src/detect` | Plugins | no |
| `src/filters` | Filters, Python regex translation | no |
| `src/transform` | INI and YAML | no |
| `src/state` | Settings, collections, baselines, Python JSON | no |
| `src/engine` | File listing, reading, workers | yes |
| `src/cli` | `argparse` behaviour and the commands | yes |
| `src/audit`, `src/verify` | Audit, verification | yes |

## Design rules that follow

1. **Reject bytes, not lines.** One SIMD pass per file looks for text every rule needs, such as `AKIA`,
   `secret` or a quoted run. Only lines it keeps reach a real regex.
2. **The exact regex always decides.** The first pass may keep too much and never too little. Test
   that by comparing with a build that skips it.
3. **Read each file once into a reused buffer per worker.** No allocation per line.
4. **List files without starting `git`** once parity holds. `git ls-files` alone costs 2.2 ms.
5. **Settle the INI question early.** Most source files fail on their first real line, so check that
   before parsing.

## Order of work

Each step ends with its cases passing in `tools/parity.py`.

| Step | Cases | Reference modules |
|---|---|---|
| 1. Command line, help text, settings | `cli/` | `core/usage/`, `settings.py` |
| 2. Regex rules, filters, line scanning, JSON output | `string/`, `scan/python`, `scan/env`, options | `plugins/`, `filters/`, `core/scan.py`, `core/potential_secret.py` |
| 3. File listing and worker pool | `scan/repo`, `scan/django`, roots, symlinks | `core/scan.py`, `util/git.py`, `util/path.py` |
| 4. INI and YAML | `scan/ini`, `scan/yaml`, `scan/markdown` | `transformers/`, `configparser`, PyYAML |
| 5. Baselines and the hook | `scan/update-*`, `hook/` | `core/baseline.py`, `core/secrets_collection.py`, `core/upgrades/`, `pre_commit_hook.py` |
| 6. Audit | `audit/` | `audit/` |
| 7. Speed | `tools/bench.py` | |
| 8. Verification | `verify/` | the `verify` methods |
| 9. Extras | `--profile extras` | `filters/gibberish/`, `filters/wordlist.py` |
| 10. Python plugins and filters | `scan/custom-*` | `util/importlib.py`, `util/inject.py` |

## Open decisions

- **Python plugins (`-p`, `-f`).** These load the user's Python files, which a native program can't
  run. Proposal: start `python3` only when one is configured.
- **`import detect_secrets`** comes after the command line. Until then, keep `model`, `detect`,
  `filters`, `transform` and `Scanner.scan_bytes` free of I/O and global state, so a C ABI library can
  wrap them.
- **Verification sends live credentials over TLS**, and Blood's TLS is unaudited. Proposal: use the
  system's `curl` until that changes.

## Blood notes

- `package.blood` has no `entry` on purpose. With one, `blood check` passes but `blood build` refuses
  every other `main` with `unsupported generics`.
- Blood is pre-alpha with no backward compatibility, so the compiler is pinned to 0.0.19.
