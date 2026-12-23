# Working on this port

- Read `docs/PARITY.md` before touching scanning code, and `docs/PLAN.md` for what comes next.
- Learn Blood from `blood guide`, `blood guide std` and `blood guide traps`. Don't guess syntax.
- Set `export PATH="$HOME/.blood/bin:$PATH" BLOOD_CC=clang-19`.
- Inner loop: `blood test`. Before finishing: `blood check`, `blood lint` and `tools/parity.py`.
- `../detect-secrets` is the reference. Never edit it.
- The reference's behaviour wins over what looks right, bugs included. Record surprises in
  `docs/PARITY.md`.
- An unported command line returns `NOT_PORTED`. Never print a partial result.
- Always pass `-n` when running the reference by hand. Without it, findings are sent to real services.
- Quote a speedup only from `tools/bench.py`, which refuses to time wrong output.
- Work on a branch in its own worktree (`tools/worktree.sh NAME`) and open a pull request to `main`.
  Commit in small steps. Stay inside the folders you own; ask before changing a shared type.
- Test tokens must be ones upstream already publishes, or be built at run time, so that GitHub's own
  secret scanning stays quiet.
- Run one `blood build` at a time in a worktree. A newer build cancels an older one.
