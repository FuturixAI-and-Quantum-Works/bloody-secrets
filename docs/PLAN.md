# Plan

## Performance

Measured on 24 December 2026 on an idle Xeon 6975P-C with 8 cores and 16 threads, with Python 3.12.3. **The code
is b613646, a commit between v0.2.0 and v0.3.0.** The goal was 1000x. Both programs scan with `-n` and give the
same output. The numbers with an `x` say how many times as fast as Python each build is.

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

- **The rows without 160,000 secrets** are from `tools/bench.py --fresh`: medians over three rounds, all in one
  session. A round has 50 runs of each build and 10 of Python, but only one of Python for Django.
- **The rows with 160,000 secrets** were timed separately in the same session, glibc and static in turn: 40 times
  with one worker per CPU and 15 times with one. Python ran 5 and 3 times. The files are made up, with 53 or 54
  passwords each. Both builds peaked at 70 to 75 MB, Python's largest process at 330 MB.
- **Factors above 100 are rounded down to tens.** Over the rounds, static on Django with one worker per CPU was
  994, 1,004 and 996 times as fast: about 1,000, not more. glibc was 1,157 to 1,196 times as fast.
- **Older versions:** v0.1.0 took 50 ms and 10.8 ms for Django with glibc. v0.2.0 is slower than this with very many
  secrets, because it builds a JSON tree of all of them before it prints.

Django 5.1 is 6,815 files and 44 MB.

- **Small runs can't reach 1000x.** Starting a program that uses glibc takes about 0.34 ms, which caps that build
  between 300x and 400x. The detect-secrets repository is small too: Python needs only 458 ms for it.
- **Very many secrets gain least.** One thread collects, sorts and prints them all, so 16 workers are only 3 times
  as fast as one there. For Django they are almost 5 times as fast.
- **One worker per CPU stays the default.** Three quarters of the CPUs looked faster on a busy machine. On an
  idle one, the glibc build of v0.1.0 took a median of 10.7 ms for Django with 12, 14 and all 16 threads, over 150
  runs each.
- **Measure on an idle machine.** With two CPUs kept busy, the glibc build of v0.1.0 took 18.6 ms for Django, not
  10.8 ms.

### Python package

`tools/bench.py --api` on the same machine, idle, with the code of v0.3.0. Both packages take
turns, and the results are the same. Django includes loading the library, but not listing the files.

| Median | Original | Ours | Speedup |
|---|---|---|---|
| `import detect_secrets` | 73 ms | 72 ms | 1.0x |
| First `scan_file` | 10.7 ms | 3.4 ms | 3.1x |
| `scan_line`, five findings | 209 us | 139 us | 1.5x |
| `scan_line`, one secret | 168 us | 77 us | 2.2x |
| `scan_file`, 3 lines | 313 us | 78 us | 4x |
| `scan_file`, 2,600 lines | 320 ms | 92 us | 3,470x |
| The same with a custom plugin | 190 ms | 14.3 ms | 13x |
| `scan_file`, 5,000 secrets | 691 ms | 43 ms | 16x |
| `scan_files`, Django | 11.1 s | 17.4 ms | 639x |
| The same, later calls | 11.1 s | 9.8 ms | 1,130x |
| The same, one worker | 111.5 s | 51 ms | 2,170x |

- **Small calls are Python's cost, not the scanner's.** Most of the time goes into checking that nothing was replaced,
  reading the settings and making objects.
- **Many secrets are, too.** The 5,000 cost about 9 us each: an object, and a check whether the program has changed the
  settings since the last one. Before that check covered everything it does now, small calls and many secrets were faster.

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

- **Verification sends live credentials over TLS**, and Blood's TLS is unaudited. Proposal: use the
  system's `curl` until that changes.
- **Linux arm64 is built with `BLOOD_CPU=generic`.** Blood's default needs Armv8.2, so it doesn't run on
  a Raspberry Pi 4 (tried with QEMU's Cortex-A72), and it gains nothing: Django with one worker took a median of 69.6 ms, and 69.5 ms
  with `generic`, over 180 runs each on a Neoverse V3.

## Static linking

**The glibc build is the default download on Linux, and the static one is for Alpine and old systems.** The rule:
the default is the build that is never dramatically slower, on a small or a large machine. A static program starts
0.1 to 0.3 ms sooner, which doesn't outweigh longer scans.

`bloody-secrets[-extras]-{x86_64,aarch64}-linux` is the glibc build, and `...-linux-static` is built against musl with
`--target <arch>-unknown-linux-musl`. For x86-64, those are the names of v0.1.0.

### Small machines

How much longer static takes than glibc, on GitHub's runners with 4 CPUs (code of 2521645, 24 December 2026).
Medians of alternating runs with the same output, each program built with an empty store. In these scans, a second
copy of the glibc program was within 3% of the first:

| | arm64, three with Neoverse N2 | x86-64, Xeon 6975P | x86-64, EPYC 7763 |
|---|---|---|---|
| Django, one worker | 1% | 5% | 4% |
| Django, one worker per CPU | 4 to 5% | 6% | 7% |
| The detect-secrets repository | 15 to 16% | 19% | 30% |
| 81,000 secrets in 3,000 files, one worker | 9 to 10% | 21% | 17% |
| 81,000 secrets in 3,000 files, one worker per CPU | 17 to 18% | 33% | 30% |
| Pre-commit hook, one file | 0.2 ms less | 0.2 ms less | 0.25 ms less |

**The cause is that musl's `malloc` keeps returning memory and asking for it again.** For the 81,000 secrets with
one worker per CPU, on a Neoverse N2, with musl's `malloc` replaced by one that keeps small blocks:

| | Static | Static, one lock | Static, memory per thread | glibc |
|---|---|---|---|---|
| Wall time | 157 ms | 129 ms | 123 ms | 134 ms |
| CPU time | 269 ms | 239 ms | 225 ms | 237 ms |
| `mmap` and `munmap` calls | 10,902 | 119 | 121 | 76 |
| `futex` calls | 1,663 | 518 | 25 | 21 |
| Page faults | 33,294 | 30,210 | 30,100 | 34,297 |

- **Most of these calls are gone in v0.3.0.** They came from a JSON tree of all secrets, which it
  no longer builds. With 160,000 secrets and 4 CPUs, static made about 22,400 before and 1,077 after. The two tables
  above are from before.
- The replacement also checks less than musl's, so part of its gain may come from that.
- On the EPYC it closes the gap as well: 264 ms, 202, 197 and 204. On the Xeon about half is left: 180 ms, 160, 158
  and 136. That is probably musl's `memcpy`, 9 to 10% of the profile there. It wasn't tried on its own.
- `BLOOD_CPU=generic` plays no part on arm64: without it, static takes as long, within 2%.
- **One arm64 runner showed several times the time**: 44% more for Django with one worker, 111% with one per CPU, and
  583% for the 81,000 secrets. This was seen once, and the cause isn't confirmed: the hardware and load weren't
  recorded. It would fit if each `mmap` or `munmap` took about 0.2 ms there, instead of about 0.002 ms. The same
  method gave normal results on five other runners.

### Between v0.2.0 and v0.3.0

Medians of alternating runs of both builds at b613646, on the idle machine from "Performance". Most CI machines have
about 4 CPUs, so the first columns are closest to them. These were four cores with one thread each, though, and
CI machines often have two cores with two threads:

| | glibc, 4 CPUs | Static, 4 CPUs | | glibc, 16 threads | Static, 16 threads | |
|---|---|---|---|---|---|---|
| Django | 17.4 ms | 18.4 ms | +6% | 9.9 ms | 11.9 ms | +20% |
| The detect-secrets repository | 3.14 ms | 3.40 ms | +8% | 2.94 ms | 3.70 ms | +26% |
| 160,000 secrets in 3,000 files | 99 ms | 122 ms | +23% | 73 ms | 103 ms | +42% |

With one worker, static took 4% longer for Django and 13% for the 160,000 secrets.

**More threads: simulated, on the same 16 real ones.** The programs were told that there are 32 or 64 CPUs, and
started about as many threads. This shows that nothing collapses, not how fast such a machine is:

| Simulated CPUs | Django, glibc | Django, static | 160,000 secrets, glibc | 160,000 secrets, static |
|---|---|---|---|---|
| 16 | 9.9 ms | 12.1 ms | 73 ms | 104 ms |
| 32 | 12.1 ms | 14.5 ms | 76 ms | 109 ms |
| 64 | 12.0 ms | 14.6 ms | 76 ms | 112 ms |

### How the static build became faster

Measured before v0.2.0 on the same machine. "Before" is `main` before the static build was made faster. Medians of
alternating runs with the same output, with 16 threads:

| | glibc before | glibc | Static before | Static | Static with C |
|---|---|---|---|---|---|
| Django, one worker per CPU | 10.9 ms | 10.0 ms | 70.2 ms | 12.2 ms | 10.1 ms |
| Django, one worker | 50.5 ms | 48.6 ms | 75.5 ms | 51.3 ms | 48.4 ms |
| The detect-secrets repository | 3.23 ms | 3.13 ms | 6.99 ms | 4.14 ms | 2.99 ms |
| Pre-commit hook, one file | 0.57 ms | 0.57 ms | 0.34 ms | 0.34 ms | 0.40 ms |
| `scan --string` | 0.57 ms | 0.57 ms | 0.35 ms | 0.36 ms | 0.40 ms |
| `--version` | 0.45 ms | 0.45 ms | 0.22 ms | 0.22 ms | 0.26 ms |
| Peak memory, Django, 16 workers | 13.1 MB | 11.3 MB | 8.8 MB | 9.2 MB | 11.0 MB |

What made it slow, in milliseconds on Django. Each cause was measured by replacing one part of musl:

| Cause | 16 workers | 1 worker | |
|---|---|---|---|
| A new buffer for every file, mostly enlarged before reading | 54 | 23 | fixed |
| `open` makes a second system call in musl | 1.7 | 0.8 | fixed, with `openat` |
| `malloc`: one lock for all threads, held during `mmap` | 1.7 | 0.8 | reduced |
| `memcpy` and the like | 0.3 | 1.6 | stays |

- **Allocate little while several workers run.** musl gives freed blocks of a few pages straight back to the
  system, and every other thread waits. What is left is spread over more than 30 places, none worth 0.2 ms.
- **Eight threads list directories, at most.** Opening a file changes a table the whole process shares. For trees
  of any size, 16 were slower than 8, with both libraries.
- **A worker's buffer starts below 128 KiB.** Above that both libraries call `mmap`, which made glibc slower.
- **"Static with C" is an experiment that isn't in the repository**: 167 lines with an allocator that keeps memory
  per thread, `mem*` with SSE2, and `open` without the second call. We decided against it. The program should
  be all Blood, and an allocator without musl's hardening is a risk in a tool that reads untrusted files.
- **Blood 0.0.19 can't replace `malloc` itself.** `@export("malloc")` passes `blood check`, but programs leave
  it out.
- **Nothing else differs.** Neither build calls `getpwnam`, `getaddrinfo` or `setlocale`, so user lookups, DNS and
  locales behave the same. Both give the right output when newer system calls such as `epoll_pwait2`, `clone3`
  and `statx` fail, as on an old kernel. No real old kernel was tried, nor a real machine with more than 16 threads.

## Python package

`tools/wheel.py` builds one wheel for all Python versions, because the library is loaded with `ctypes`.

- **`src/api/api.blood`** exports plain C functions. One call takes many file names and returns one buffer of JSON.
  `ctypes` lets other threads run meanwhile, and `scan_files` starts short-lived Python threads, so nothing is left
  over that would break `fork`.
- **`_hook.py`** notices what a program replaces, by comparing every watched module and class before each call.
- **`_scan.py`** decides who scans: the library alone, the library with upstream's code for custom plugins, filters
  and verification (`_mixed.py`), or only upstream's code.
- **`src/installed.blood`** is the wheel's command. It looks beside itself for the extras that are installed.
- **The library needs glibc 2.17** or newer. `tools/wheel.py` links it with the glibc of Debian 10, which it downloads
  and checks by its hash. Such a library asks for nothing newer than 2.16 on x86-64, although Debian 10 has 2.28.
  Linked with Ubuntu 24.04's, it would need 2.34.
- **The wheel's commands are static** and need no glibc, so both Linux wheels hold the same ones.
- **Nothing shipped is written in C.** `tools/no_c_gate.py` checks that the repository holds none.
- **The library needs AVX2,** because building it without costs 18%. The wheel's commands don't need it.
- **No source distribution.** `pip` would try to build it wherever no wheel fits, and needs the Blood compiler
  for that. A clear "no matching distribution" is better.

## Custom Python plugins and filters

A native program can't run them, so the port starts `python3` (or `DETECT_SECRETS_PYTHON`), and only when
an option or a baseline names one. It needs Python 3.8 or newer and nothing from PyPI: the binary carries
upstream's own package as text in `src/python/sources.blood`. After editing `src/python/helper.py`, run
`tools/gen_python.py`; CI checks that the two agree. Compare changes with `tools/python_gate.py`.

## Blood notes

- `package.blood` has no `entry` on purpose. With one, `blood check` passes but `blood build` refuses
  every other `main` with `unsupported generics`.
- On a Mac, run `blood test --release`. Without `--release`, Blood 0.0.19 refuses to compile 17 of the 88 tests, all
  through `names_of` in `src/detect/detect.blood`, which returns a pair of views: `[lower] rejected emit: call at
  block 1 inst 1 of function row 253 passes arguments unlike its callee's parameters (...detect.secret_type ->
  ...detect.names_of): result 733 expected 2666 (dev)`. The same code compiles and passes on both kinds of Linux,
  and with `--release` on a Mac, so we take it for a bug of the compiler.
- Blood is pre-alpha with no backward compatibility, so the compiler is pinned to 0.0.19.
