#!/usr/bin/env bash
# Prepares everything the port is checked against. Safe to run again.
set -euo pipefail
cd "$(dirname "$0")/.."

REF="${DS_REF:-../detect-secrets}"
REF_SHA=5e141933554a0b74e7341841f318be21e895339c
DJANGO_SHA=373cb3037fe4e67adbac9ac43340391e859aa957

command -v clang-19 >/dev/null || { echo "install clang-19 first: sudo apt-get install clang-19 lld-19" >&2; exit 1; }
command -v hyperfine >/dev/null || { echo "install hyperfine first: sudo apt-get install hyperfine" >&2; exit 1; }
[ -x "$HOME/.blood/bin/blood" ] || { echo "install Blood 0.0.19 first: https://github.com/anomalyco/blood#get-started" >&2; exit 1; }

if [ ! -d "$REF" ]; then
    git clone https://github.com/Yelp/detect-secrets.git "$REF"
    git -C "$REF" checkout -q "$REF_SHA"
fi

if [ ! -d .venv-extras ] || [ ! -d .venv-plain ]; then
    python3 -c 'import sys; sys.exit(sys.version_info[:3] != (3, 12, 3))' || { echo "python3 must be 3.12.3, as in Ubuntu 24.04: messages differ between 3.12 releases" >&2; exit 1; }
fi

# `extras` has every optional dependency plus upstream's test suite.
if [ ! -x .venv-extras/bin/detect-secrets ]; then
    python3 -m venv .venv-extras
    .venv-extras/bin/pip -q install -r "$REF/requirements-dev.txt"
    .venv-extras/bin/pip -q install -e "$REF"
fi
# `plain` is what `pip install detect-secrets` gives you.
if [ ! -x .venv-plain/bin/detect-secrets ]; then
    python3 -m venv .venv-plain
    .venv-plain/bin/pip -q install -c <(grep -v '^tox' "$REF/requirements-dev.txt") PyYAML requests
    .venv-plain/bin/pip -q install --no-deps -e "$REF"
fi

if [ ! -d .cache/corpus/django ]; then
    git clone -q --depth 1 --branch 5.1 https://github.com/django/django.git .cache/corpus/django
fi
[ "$(git -C .cache/corpus/django rev-parse HEAD)" = "$DJANGO_SHA" ] || { echo "django corpus is not at $DJANGO_SHA" >&2; exit 1; }

"$HOME/.blood/bin/blood" pkg fetch

echo "ready"
