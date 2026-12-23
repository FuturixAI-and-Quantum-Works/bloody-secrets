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

- **`import detect_secrets`** comes after the command line. Until then, keep `model`, `detect`,
  `filters`, `transform` and `Scanner.scan_bytes` free of I/O and global state, so a C ABI library can
  wrap them. A scan verifies through the service `Checking`. `scan_bytes` provides a layer that refuses, so
  it needs nothing; a binding that verifies calls `scan_owned` with a layer of its own, or with `Network`.
- **Verification sends live credentials over TLS**, and Blood's TLS is unaudited. Proposal: use the
  system's `curl` until that changes.
- **Static linking** would save about 75 us on every start, and only there: a scan of Django did not
  change. Loading libc is most of what is left of a short run.

  | Median of 400 alternating runs | Dynamic | Static glibc |
  |---|---|---|
  | An empty program | 336 us, 56 page faults | 254 us, 32 |
  | `--version` | 436 us, 97 | 356 us, 71 |
  | `scan --string` | 536 us, 121 | 463 us, 98 |

  - How it was tried: `package.blood` refuses `-static` in `ld_flags`, so `BLOOD_CC` pointed to a script
    that adds `-static` to clang's link step. That gives a static glibc, which is under the LGPL. It was
    for measuring only and must not be released.
  - The way to do it is `blood build --target x86_64-unknown-linux-musl`, which always links statically.
    musl is under the MIT licence. It needs `musl-dev`, or `BLOOD_MUSL_SYSROOT` set to a folder with
    musl's `libc.a` and start files. This has not been tried.
  - Before switching, check that musl's `malloc` and `memcpy` don't slow down large scans, with one
    worker and with many.

## Custom Python plugins and filters

A native program can't run them, so the port starts `python3` (or `DETECT_SECRETS_PYTHON`), and only when
an option or a baseline names one. It needs Python 3.8 or newer and nothing from PyPI: the binary carries
upstream's own package as text in `src/python/sources.blood`. After editing `src/python/helper.py`, run
`tools/gen_python.py`; CI checks that the two agree. Compare changes with `tools/python_gate.py`.

## Blood notes

- `package.blood` has no `entry` on purpose. With one, `blood check` passes but `blood build` refuses
  every other `main` with `unsupported generics`.
- Blood is pre-alpha with no backward compatibility, so the compiler is pinned to 0.0.19.
