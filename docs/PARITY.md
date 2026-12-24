# Parity

The reference is Yelp/detect-secrets at `5e141933` (1.5.0 plus 50 commits) on Python 3.12.3, the
version Ubuntu 24.04 ships. The exact release matters: newer ones print `(choose from scan, audit)`
where 3.12.3 prints `(choose from 'scan', 'audit')`. The reference lives in `../detect-secrets` and
must stay unmodified; the tools check both.

`tools/cases.py` lists the command lines. For each one, `tools/parity.py` compares exit status,
stdout, stderr and every changed file. To claim a behaviour works, add a case for it.

## Allowed differences

| Difference | Why |
|---|---|
| `generated_at` | It is the current time |
| Traceback text | Where Python crashes, only the exit status, stdout and files must match |
| Which token `--string` reports | Python picks from a set, so it changes from run to run. Any answer seen across 24 hash seeds counts |
| The order of files in `-v` logs | Python lists files in the file system's order and scans them in parallel. See below |
| Which filter a log line names, if several apply | Python keeps its default filters in a set. Any answer seen across 24 hash seeds counts |
| Characters added after Unicode 15.0 | Upstream's own answer depends on the Python version |
| An audit contacts no service | See below |

`-v` logs of several files are compared in one of two ways, set by `Case.log`. With `files`, the
reference runs with `-c 1`, so a file's lines stay together: they must match exactly and in order, and
only whole files may trade places. With `lines`, for parallel runs, the sorted lines must match, so a
missing, extra or changed line still shows, but not which file it belongs to. Use `files` where possible.
If custom code is named, by an option or in a baseline, several of the port's workers can log at once, and
`tools/fuzz.py` uses `lines`. A log of one file, or of the hook, is compared as it is. The port logs files in the
order it lists them.

If the verification filter is on, which it is unless the baseline was made with `-n`, upstream's `audit`,
`audit --diff` and `audit --report` verify each secret again when they look it up in its file. They never use the
answer: they take the value, and the labels and `is_verified` come from the baseline. The port sends nothing. So
it also doesn't stop where the original crashes while it prepares such a request, for example for a Cloudant
password with `İ`, which can't be sent as Latin-1. Custom plugins don't matter here. Neither program can audit
their secrets: both stop with status 1 before any `verify` of theirs runs.

`tools/fuzz.py` expects from the port what the original does when its plugins verify nothing, but only if the
original's traceback goes from `audit` through a plugin's `verify`.

## Random runs

`tools/fuzz.py` makes random repositories, baselines and command lines, runs both programs in both profiles
and compares them like `tools/parity.py`. A case can be a sequence: scan, change files, scan again with the
baseline, label it, run the hook. It makes a differing case as small as it can and stores it, and
`--replay FILE` runs it again. The same `--seed` gives the same cases.

- For speed, the reference is loaded once and forks for each run, with one worker process. One in 50 cases,
  and every difference, also runs with the real program.
- A run the port refuses with status 70 isn't counted as the same, but by its reason.
- `timeout` counts runs in which the original took over 25 seconds. The case is stored, with what the port
  did. Only the original's known hang after a crash (see "Traps") is excused, as `the original hung`. The
  case is played again until the original ends. Then its scan must have failed in a worker, and the port
  must agree with it as after any crash, and must also have named its exception in full. `OWN_WORDS` in
  `tools/parity.py` lists the few exceptions that the port words differently. `tools/verify_gate.py` has the
  same rule.
- Before a git index is damaged, its file times and inodes are set to zero. Git's message can show bytes of
  the index, and these were chance.
- `by seed` counts runs that are only the same under another hash seed (see "Allowed differences").
- Everything runs in the network jail of `tools/verify_gate.py`, so runs without `-n` can't reach a service:
  they show what happens when nothing answers.
- Custom plugins and filters come from `tools/python_samples` and from files in the tree, named by options
  or by the baseline. For the hook, `--string` and `-c 1`, the calls that custom code gets are compared too. After a
  crash, the port's must be the first of the original's, whose worker goes on to other files until it is stopped.
- Repositories have odd indexes, links, nested repositories, damaged files and other index versions. One in
  ten cases sets `GIT_` variables, with which the port asks git. Otherwise it reads the index itself.

`tools/fuzz.py --upstream` runs upstream's own tests, records what they pass to the original, and turns
that into runs of both programs: 941 of the 1,039 tests. The other 98 can't be a run with `-n`:

| Tests | Why |
|---|---|
| 46 of the plugins | They verify a secret over a fake network, or test a helper only that uses. `tools/verify_gate.py` covers verification |
| 8 in `core/potential_secret_test.py`, 6 in `core/secrets_collection_test.py` | They compare, trim or print Python objects, or scan a diff, which neither program offers |
| 11 in `core/plugins/initialize_test.py`, 1 in `core/upgrades` | They look up or load plugin classes, mostly custom ones |
| 16 in `util` | Helpers by themselves: colours, versions, code snippets |
| 8 in `audit` | The iterator and the prompt by themselves. Labelling uses both |
| `plugins/base_test.py`, `transformers/import_test.py` | They list Python classes |

## Platforms

Everything is compared with the original on the same machine: Linux on x86-64 and arm64, and macOS 15 on arm64,
always with Python 3.12.3. That of the Mac gets the security fixes that Ubuntu adds to `http` and `urllib`, as the
port follows them. Linux arm64 has no differences of its own. On macOS:

- **Python starts worker processes afresh**, where Linux copies the main process. So with several files, `-v` says
  nothing about them, the gibberish model is merged only once, with other scores than on Linux, and files with
  custom code are loaded again in every worker. The port does the same.
- **The port always asks git** for the files of a repository, because `src/engine/git_find.blood` knows the rules
  of git on Linux only.

## Two references

A plain `pip install detect-secrets` and one with the optional extras behave differently **by
default**: with extras, the gibberish filter is always on. On upstream's own repository that is 285
secrets against 185. `--help` and `filters_used` differ too.

Both are targets, built as separate programs from one code base: `detect_secrets.main` and
`detect_secrets.extras.main`. `--profile extras` selects the second in the tools.

## Traps

Each of these was measured, not guessed.

- **`\v`** is one character (`\x0b`) in Python and a class in PCRE. Every keyword rule uses it.
- **`\s`** in Python includes `\x1c` to `\x1f`.
- **`\w`** in Python excludes combining marks and connector punctuation other than `_`.
- **Case-insensitive `i`** also matches `İ` and `ı`.
- `to_pcre` in `tools/regex_gate.py` handles all four. With it, all 84 patterns in the reference
  give the same spans, for every group, on 8,169 lines. Patterns that users pass to `--exclude-*`
  need the same translation inside the port.
- **Blood's PCRE engine has a step budget.** Use the `try_*` calls or check `budget_exceeded()`.
  A search that runs out looks like "no secret here" otherwise.
- **Every file is first tried as an INI file**, whatever its extension. Files of unknown type with no
  findings are tried again with a `[global]` header. This needs a faithful `configparser`.
- **YAML goes through PyYAML**, which is YAML 1.1 with its own line-number quirks. Blood's `yaml`
  package is 1.2.2, so it can't be used as is.
- **Entropy** adds terms in charset order. Floating-point order matters at the limit and in the three
  decimals `--string` prints.
- **`--only-allowlisted` crashes** on an empty file.
- **The original sometimes never ends** when a worker process fails, for example on a broken
  `--exclude-lines` with several files: 2 or 3 of 1,000 runs on a busy machine. `Pool.terminate` kills the
  workers, which may have gone on to other files. If one of them holds the lock of the queue for results
  just then, a thread waits for that lock forever, and `terminate` for the thread. It never happened with
  one file, or in a scan that succeeds. The port ends with status 1.
- **Gates that meet this ask the original again**, up to three times: `fuzz.py`, `verify_gate.py`, `parity.py` and
  `flow_gate.py`. `python_gate.py` always gives it several tries. A port that hangs is always wrong.
- **The original can lose what custom code prints** in a scan of several files. `Pool.terminate` kills the
  workers at the moment they would write out their buffered output: 0 to 23 of 150 runs on a busy machine lost
  a line. The port waits for its workers and always prints it. So does `tools/fuzz_server.py`.
- **On a Mac, the port's workers never run what custom code gave to `atexit`**, and the original's often do, on some
  machines nearly always; it depends on how fast the pool kills them. Python starts workers afresh there, so they have
  such functions of their own. The program itself always runs them, in both. This difference is harmless, and
  `tools/python_gate.py` accepts it.
- **`-n` matters.** Without it, upstream sends what it finds to AWS, Slack, Stripe and others to
  check it. The harness points both programs at a closed proxy port.

### INI

- **One key that can't be found drops every later line of the file**, for example after a tab before
  `=`. A successful but empty result is common, and then the raw lines are scanned.

### YAML

- **Ordinary YAML can crash the original**, and the whole scan with it: `a: 2001-02-30`, `!!int x`,
  `!!bool x`, `!!str [a]`, or a list item containing the text `__line__`. The port stops too.
- **`&a [*a]` never finishes** in the original. The port fails with a message that names the file.
- An invalid `!!binary` value or an unknown tag is an ordinary parsing error, so the raw lines are
  scanned.

### Detectors

- **A finding isn't always the whole token.** GitHub and main GitLab tokens give only the prefix
  (`ghp`, `glpat`), `glcbt-` tokens without a partition give an empty secret, and JWTs never include
  the signature. Hashes in baselines depend on this.
- `172.16x` and `172.2xx` addresses count as private, although they aren't.
- Long s and the Kelvin sign match `s` and `k` in rules that ignore case.
- Entropy needs the exact `log` that Python calls: the last bit decides whether a string passes whose entropy is
  exactly the limit, such as a hex string of 24 characters with counts of 9, 3, 3 and nine times 1. On Linux that is
  glibc's, which `src/detect` computes itself, as Blood's `ln` can differ in the last bit. On macOS it is the
  system's, the only C function that the code that scans may call: `src/maclog.blood`.
- `int()` refuses more than 4,300 digits, which affects hex entropy and numbers in JWTs.
- A JWT whose JSON nests 9,988 levels crashes the original.

### Filters and regular expressions

- **Merging the gibberish model again changes its scores.** The original does that once per
  configuration and once more in every worker, so a file can score differently alone than in a scan of
  several files. `tools/gibberish_rounds.py` checks every flow.
  For what custom plugins find, `gibberish/` in `tools/python_gate.py` has a secret whose score tells the
  number of merges.
- Gibberish scores need Python 3.12's corrected `sum` and the same `log` as entropy. The tables of the
  built-in model have glibc's logarithms, so on macOS the port computes them from the model's counts instead.
- An empty word list crashes the original the first time the filter runs.
- With IGNORECASE, a class such as `[𐐀x]` doesn't match `𐐀` itself, and `(?a:\W)` at the start of a
  pattern can't match a letter outside ASCII. `\B` never matches an empty string.

### Files

- One file and several files follow different rules for the names in the output, and with `-C` for
  `is_invalid_file` too.
- `--string` ignores `--exclude-lines` and the indirect-reference filter.
- Names that git prints in quotes never match a file, so those files are skipped without
  `--all-files`.

### Logging

- **The log never names a secret or its filter.** The original formats the line twice, so every ignored
  secret gives ``Skipping "0" due to `1`.`` Only the number of these lines says anything.
- `-v` changes nothing for `audit` and `--list-all-plugins`. `Redundant --disable-filter` and
  `Duplicate plugin detected` are logged before `-v` takes effect, so they never show.
- `Invalid filter` appears each time the filters are loaded: once per process, and again after every
  file `--only-allowlisted` reads.

### Settings and baselines

- `--force-use-all-plugins` also puts the filters back to their defaults.
- A value of `0` for `--gibberish-limit`, `--base64-limit` or `--hex-limit` is ignored.
- Worker processes turn `is_invalid_file` and `is_non_text_file` back on, even if they are disabled,
  unless exactly one file is scanned.
- When a baseline has another version, the hook saves the old file with new results. Unknown keys and
  `generated_at` stay.

### Git

- In ordinary repositories the port starts no git process. `src/engine/git_find.blood` lists the rules it
  relies on; whenever one doesn't clearly hold, it asks git. Checked against git 2.43.0 and 2.56.1.
- The original crashes if git isn't installed, so the port still looks for it on `PATH`.

### Verification

- For AWS, any answer other than 403 counts as a working key, even a server error.
- A missing CA bundle silently ends the scan of a file, but gives a traceback with `--string`.
- With several secrets on one line, the order of the requests depends on Python's hash seed.
- The port sends its requests with `curl`. `User-Agent`, header order and `CONNECT` headers differ, and
  without a CA variable it trusts the system's certificates, not certifi's.
- `curl` runs under `/bin/sh`, which stops it when the program ends, even by `kill -9`.
- `curl` sometimes ends a body where Python wouldn't: with `Transfer-Encoding` on two lines or in a list, or
  chunk sizes like `0x3`. The port refuses such replies.
- Cookies follow Python 3.12.3 with Ubuntu's fix for CVE-2026-124249, which changed what deletes them.
- After a crash in a scan of several files, the original's worker may still start on the next file before it
  is stopped. So its requests and `-v` lines for that file come and go; the port makes none.

### Custom plugins and filters

- `sys.exit` in custom code makes the original wait forever if it scans several files.
- `--only-allowlisted` loads filter files again for each file that has an allowlisted line.
- With `--disable-plugin`, a baseline's custom plugins fail to load.
- `--slim` crashes if a custom secret has no line number.
- `-f` stores no `file_hash`.
- `KeyboardInterrupt` in custom code ends the port with status 130, and the original by signal.
- `sys.path` lacks the folder of the original's script, and `sys.argv[0]` is the bare program name.

### Audit

- The prompt goes to stderr on a terminal and to stdout otherwise.
- Answering "no" stores `is_secret: true`, because the question is whether the string may be committed.
  Skipping takes back a label given earlier in the same session.
- `--diff` skips all consecutive secrets with the same hash, even across files. `--stats --diff`
  crashes.
- `--diff` loads custom filters without running them, twice for every secret it shows: before the search those
  of the second baseline, and after it those of the secret's own. A name without a dot, or a file that fails,
  ends it there. The other modes never load filters.
- Audit never loads custom plugins, so it crashes when it saves a baseline that names one.
- The original may contact services while it looks for a secret again, and ignores the answer. The
  port never does.
- **A Mac's terminal can lose the end of the output** when the last program using it ends before everything is read.
  `/bin/echo` alone lost its line in 12 of 3,000 runs. A gate that uses a terminal has to keep it open, as a shell
  does. `tools/audit_gate.py` does, and lost none of 3,000.

## Python package

The wheel holds upstream's own Python files. Only `detect_secrets/__init__.py` has lines added, which let
`python/bloody_secrets` replace the scan functions while the modules load. Whenever the native scanner can't give
the same answer, upstream's function runs unchanged.

- **What counts as the same** is what a program can see: results and their order, exceptions, log messages, and the
  settings afterwards. `tools/api_gate.py` compares random programs. With `--settings`, they mostly change settings,
  plugins, filters and caches, also while they read the results of a scan. `tools/api_changes.py` tries every pair of
  20 such changes at each point of a scan, for several seeds of Python's text hashes, as these decide the order of
  secrets in a line.
- **Settings are read again for each call,** and compared with what the library was last given. They are compared again
  after each secret that a scan hands out, which takes 3 us.
- **Upstream's 1,039 tests** give the original's results on the installed wheel: 1,033 pass, and 6 fail as upstream
  expects. But every test mocks the log, so of 128 scan calls none uses the library. That run only tests the
  fallback. `tools/api_suite.py` therefore runs them again without this mock, with the same results. That is the run
  that tests the library: it does 75 calls alone and 26 together with Python, and 27 stay with Python.
- **Results depend on the Python version, and the package follows the one it runs in,** as the original does.
  `argparse` texts of `detect_secrets.main` come from that Python. The installed commands are native and print what
  3.12.3 prints.
- **Unicode:** characters on which Python 3.8 to 3.15 disagree go to Python, and so does all text outside ASCII on a
  Python with a newer Unicode.
- **Gibberish scores** need Python 3.12's `sum`, so that filter runs in Python on older versions.
- **PyYAML** 6.0 and every 6.0.x use the library. With any other version, or a `SafeLoader` that a program changed,
  Python does the scan.
- **A trap** in the library raises `bloody_secrets.NativeError`. It doesn't end the program or return a wrong result.
- **Threads with less than 512 KB of stack** scan in Python.
- **Modules that load in another way** make Python do the scan: through a finder that a program put in front, through
  Python's own finder after `sys.path_importer_cache.clear()`, or by hand through `sys.modules`. Nobody knows if those
  are as upstream wrote them. `tools/api_loading.py` tries each way at five moments, with seven kinds of scans.

Known differences:

- A function of `detect_secrets` that is replaced while a generator of `scan_file` is half read counts from the next
  call on. Settings, plugins, filters and caches that change by then count at once: upstream's code does the rest of
  the file. If the file has changed or gone by then, too, that raises an error, as its other lines are unknown.
- Replaced functions, methods and constants of `detect_secrets` are noticed, also if a list, a dictionary or the code
  of a function is edited in place. Two edits are not: the defaults of a function's parameters, and a list that one of
  upstream's internal caches holds, such as the patterns of `pragma: allowlist secret`.
- If a file raises an error in one of upstream's processes, `scan_files` keeps the secrets of the files that were
  done by then. Which those are is chance, also with the original. When a file name, upstream's reader of YAML, a
  pattern or an option of a plugin raises it, that is known beforehand, and the processes run only upstream's code,
  after as much has been loaded as with the original. The odds are then close, but not the same: a process sees
  fewer lines of the next file before it is stopped, as it starts on that file about 0.2 ms later, and our pool, which
  avoids the hang below, stops it up to 0.1 ms sooner. Only custom code that notes its calls can tell. When custom
  code raises it, more files are usually done, as each takes less time.
- After such an error, the original sometimes never returns: Python's `Pool` kills a process that holds a lock. The
  package stops its processes in another order, so it always returns, with one of the original's results.
- A mock that is active when upstream would load its transformers doesn't affect them.
- `scan_files` scans in threads, not processes, so code that counts processes sees none.
- In a daemonic process, such as a worker of `multiprocessing.Pool`, the original's `scan_files` raises an
  `AssertionError` for several files, as such a process may not start others. The package scans them.
- `inspect.getsourcefile` and `inspect.getsource` of the replaced functions give the package's file and code.

## Known gaps

The port reports each of these. It never passes them off as "no secrets", except where noted.

- Baselines with secret fields of unusual types, or plugin and filter names that aren't text.
- Non-empty `custom_plugin_paths` in baselines older than 1.0.
- YAML mappings that set their own `__line__`, `__value__` and `__original_key__` to unusual values.
- User patterns that need too many steps on a long line, such as `x.*y.*z` on 10,000 characters.
- User patterns with `\N{...}`, repeat counts above 65,535 or a few unusual back references and
  conditions.
- Custom plugins: secrets with fields of unusual types, and file names that aren't UTF-8.
- Server replies too malformed for `curl`, such as the status line `HTTP/1.9 200`, and a few unusual
  redirects and encodings, while verifying.
- **Not reported:** a server's reply that claims to be packed with `deflate` but holds garbage. Blood's
  library may call it broken where zlib still waits for more, so the secret counts as unverified.
- **Not reported:** a `git` on `PATH` that is executable but can't run, for example because a library is
  missing. The original crashes there.
- **Not reported:** custom code that changes `context.lines` or the settings during a scan. The port's own
  filters don't see it.
- **Not reported:** packages that custom code imports must be installed for the Python in use. The
  original's own `requests` and PyYAML aren't supplied. A plugin that inherits a built-in `verify` needs
  neither, unless it calls `super().verify`.
- **Not reported:** what custom code prints in worker processes. The original loses some of it by chance;
  the port prints it if the scan succeeds. If the scan crashes, the port never does, and the original does in
  a few cases, depending on the files left to scan: 10 of 9,000 random runs.
- **Not reported:** if a plugin's `json()` can't be written as JSON, the original empties the baseline
  and the port leaves it alone.
- **Not reported:** Python's `FutureWarning` text for some user patterns.
- **Not reported:** with several files and a filter that doesn't exist, every worker process of the
  original logs `Invalid filter` once. The port starts fewer of them, so it logs fewer. The same goes for whatever the
  module of a custom filter prints or does when it is loaded: 6 times with the original and 3 with the port for five
  small files, and equally often with `-c 1` or `-c 2`. On Linux, workers inherit the modules of custom plugins.
- **Not reported:** in YAML nested 321 to 323 levels deep, Python's recursion limit depends on the
  exact call path, so the port may crash where the original doesn't, or the other way round.

## Not covered yet

- Windows
- Macs with Intel processors: Blood has no toolchain for them
