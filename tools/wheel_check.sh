#!/usr/bin/env bash
# tools/wheel_check.sh: builds the Python package for this machine, installs it, and compares it with the
# original. CI runs it on every platform, after `tools/setup.sh`. Needs the network only to install.
set -euo pipefail
cd "$(dirname "$0")/.."
step() { # step COMMAND...: runs it in a fold of its own, with its time.
    local start=$SECONDS
    echo "::group::$*"
    "$@" || { echo "::endgroup::"; echo "::error::failed: $*"; exit 1; }
    echo "::endgroup::"
    echo "$((SECONDS - start)) s: $*"
}
# compare COMMAND...: the same, but the others still run if it fails, as CI may wait hours for a Mac.
failed=0
compare() { (step "$@") || failed=1; }

if [ "$(uname)" = Darwin ]; then PATH="$PWD/.cache/bin:$PATH"; fi
theirs=.venv-extras/bin/python
venv=build/wheel-venv
rm -rf build/wheelhouse "$venv"
step tools/no_c_gate.py
step tools/wheel.py --out build/wheelhouse
python3 -m venv "$venv"
# The same versions as the original's, so that only ours differs.
$theirs -m pip freeze --exclude-editable > build/wheel-packages.txt
step "$venv/bin/pip" install -q -r build/wheel-packages.txt build/wheelhouse/*.whl
step "$venv/bin/python" tools/wheel_try.py
compare tools/api_suite.py --python "$venv/bin/python" --original "$theirs"
compare "$venv/bin/python" tools/api_host.py --calls 50000
compare $theirs tools/api_changes.py --ours "$venv/bin/python"
compare $theirs tools/api_loading.py --ours "$venv/bin/python" --some 700
# It keeps the programs from the network.
if python3 tools/verify_jail.py --test; then
    jobs=$(getconf _NPROCESSORS_ONLN)
    compare $theirs tools/api_gate.py --ours "$venv/bin/python" --keep-going --cases 300 --jobs "$jobs"
    compare $theirs tools/api_gate.py --ours "$venv/bin/python" --keep-going --cases 300 --jobs "$jobs" --settings
else
    echo "::warning title=Python programs not compared::This system can't keep programs from the network, so the gate was skipped."
fi
exit "$failed"
