#!/usr/bin/env bash
# tools/ci_setup.sh: installs what this machine needs to build and compare the port. For CI, on Ubuntu
# 24.04 or a Mac. On a Mac it also collects the programs that the gates use into `.cache/bin`.
set -euo pipefail
cd "$(dirname "$0")/.."
blood="$(sed -n 's/.*toolchain: "\(.*\)".*/\1/p' package.blood)"
downloads="$(mktemp -d)"

if [ "$(uname)" = Darwin ]; then
    export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1
    brew install -q hyperfine gnu-sed gnu-tar
    # Messages differ between 3.12 releases, and Homebrew only has the last one.
    python="$HOME/.cache/bloody-secrets/python-3.12.3"
    if [ ! -x "$python/bin/python3" ]; then
        curl -fsSL --proto '=https' -o "$downloads/python.tar.gz" \
            https://github.com/astral-sh/python-build-standalone/releases/download/20240415/cpython-3.12.3%2B20240415-aarch64-apple-darwin-install_only.tar.gz
        echo "ccc40e5af329ef2af81350db2a88bbd6c17b56676e82d62048c15d548401519e  $downloads/python.tar.gz" | shasum -a 256 -c -
        mkdir -p "$python"
        # The security fixes that Ubuntu adds to `http` and `urllib` of its 3.12.3 change how requests behave.
        ubuntu=3.12.3-1ubuntu0.19
        curl -fsSL --proto '=https' -o "$downloads/ubuntu.tar.xz" \
            "https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/python3.12/$ubuntu/python3.12_$ubuntu.debian.tar.xz"
        echo "c5d37b4649e585ac1810d4c10afec84815528671bd84f12a80e1553bf7b4d35d  $downloads/ubuntu.tar.xz" | shasum -a 256 -c -
        tar -xJf "$downloads/ubuntu.tar.xz" -C "$downloads" debian/patches
        mkdir "$downloads/python"
        tar -xzf "$downloads/python.tar.gz" -C "$downloads/python" --strip-components=1
        while read -r name _; do
            if grep -qE '^\+\+\+ [^/]+/Lib/(http|urllib)/' "$downloads/debian/patches/$name"; then
                (cd "$downloads/python" && git apply -p2 --directory=lib/python3.12 \
                    --include='lib/python3.12/http/*' --include='lib/python3.12/urllib/*' "$downloads/debian/patches/$name")
            fi
        done < <(grep -v -e '^#' -e '^$' "$downloads/debian/patches/series")
        cp -R "$downloads/python/." "$python"
    fi
    mkdir -p .cache/bin
    # Not a link: this Python looks for its library next to the path it was started by.
    printf '#!/bin/sh\nexec "%s" "$@"\n' "$python/bin/python3" > .cache/bin/python3
    chmod +x .cache/bin/python3
    ln -sf "$(brew --prefix)/bin/gsed" .cache/bin/sed
    ln -sf "$(brew --prefix)/bin/gtar" .cache/bin/tar
    ln -sf "$(brew --prefix)/bin/hyperfine" .cache/bin/hyperfine
    if [ -n "${GITHUB_PATH:-}" ]; then echo "$PWD/.cache/bin" >> "$GITHUB_PATH"; fi
else
    sudo apt-get update -qq
    sudo apt-get install -y -qq clang-19 lld-19 hyperfine musl-dev python3.12 python3-venv
    # Runs the programs as if on an older processor.
    if [ "$(uname -m)" = aarch64 ]; then sudo apt-get install -y -qq qemu-user-static; fi
fi

curl -fsSL --proto '=https' -o "$downloads/install.sh" \
    "https://raw.githubusercontent.com/anomalyco/blood/v$blood/tools/install/install.sh"
sh "$downloads/install.sh" --version "$blood"
if [ -n "${GITHUB_PATH:-}" ]; then echo "$HOME/.blood/bin" >> "$GITHUB_PATH"; fi
rm -r "$downloads"
