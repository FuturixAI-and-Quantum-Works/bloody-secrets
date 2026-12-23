#!/usr/bin/env bash
# tools/worktree.sh NAME: a worktree at ../detect-secrets-wt/NAME on branch NAME, sharing this
# checkout's Python references and corpus but with its own build, Blood store and parity work tree.
set -euo pipefail
name="${1:?usage: tools/worktree.sh NAME}"
main="$(cd "$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")" && pwd)"
base="$main/../detect-secrets-wt"
mkdir -p "$base"
base="$(cd "$base" && pwd)"
[ -e "$base/detect-secrets" ] || ln -s "$(cd "${DS_REF:-$main/../detect-secrets}" && pwd)" "$base/detect-secrets"
git -C "$main" worktree add -q -b "$name" "$base/$name" main
ln -s "$main/.venv-plain" "$main/.venv-extras" "$base/$name/"
mkdir -p "$base/$name/.cache"
ln -s "$main/.cache/corpus" "$base/$name/.cache/corpus"
echo "$base/$name"
