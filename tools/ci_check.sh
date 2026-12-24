#!/usr/bin/env bash
# tools/ci_check.sh: the checks and gates that CI runs on Linux arm64 and macOS, after `tools/ci_setup.sh`
# and `tools/setup.sh`. The original on the same machine is what counts.
set -euo pipefail
cd "$(dirname "$0")/.."
step() { # step COMMAND...: runs it in a fold of its own, with its time.
    local start=$SECONDS
    echo "::group::$*"
    "$@" || { echo "::endgroup::"; echo "::error::failed: $*"; exit 1; }
    echo "::endgroup::"
    echo "$((SECONDS - start)) s: $*"
}

step blood check
# Without `--release`, Blood 0.0.19 refuses to compile 17 of the tests for macOS.
if [ "$(uname)" = Darwin ]; then step blood test --release; else step blood test; fi
step tools/libc_gate.py
step tools/gen_python.py --check
step .venv-extras/bin/python tools/regex_gate.py
step .venv-extras/bin/python tools/detect_gate.py --quick
step .venv-extras/bin/python tools/gibberish_rounds.py
step .venv-extras/bin/python tools/git_gate.py --worlds 200
for profile in plain extras; do
    step tools/parity.py --allow-missing --show --profile "$profile"
    step .venv-extras/bin/python tools/python_gate.py --quick --jobs 4 --show --programs build --profile "$profile"
done
# Never without the jail: it is what keeps test secrets from real services.
if python3 tools/verify_jail.py --test; then
    for profile in plain extras; do
        python=.venv-$profile/bin/python
        step $python tools/verify_gate.py --cases 300
        step $python tools/verify_gate.py --programs --cases 300
        step $python tools/verify_gate.py --programs --custom --cases 150
    done
else
    echo "::warning title=Verification not compared::This system can't confine the programs to one port, so the gate was skipped."
fi
