# Parity

The reference is Yelp/detect-secrets at `5e141933` (1.5.0 plus 50 commits) on Python 3.12. It lives
in `../detect-secrets` and must stay unmodified; the tools check that.

`tools/cases.py` lists the command lines. For each one, `tools/parity.py` compares exit status,
stdout, stderr and every changed file. To claim a behaviour works, add a case for it.

## Allowed differences

| Difference | Why |
|---|---|
| `generated_at` | It is the current time |
| Traceback text | Where Python crashes, only the exit status, stdout and files must match |
| Which token `--string` reports | Python picks from a set, so it changes from run to run. Any answer seen across 24 hash seeds counts |
| Characters added after Unicode 15.0 | Upstream's own answer depends on the Python version |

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
- **`-n` matters.** Without it, upstream sends what it finds to AWS, Slack, Stripe and others to
  check it. The harness points both programs at a closed proxy port.

## Not covered yet

- Successful verification, which needs a fake server
- `-v` log output
- Upstream's 1,039 tests, which call Python functions. Their inputs should become cases
- Windows and macOS
