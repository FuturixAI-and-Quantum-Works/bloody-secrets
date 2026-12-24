#!/usr/bin/env bash
# tools/release.sh: builds the programs of a release for this machine, compares them with the original,
# and packs them into `dist`. Needs `tools/setup.sh` and, for the static programs, `musl-dev`.
set -euo pipefail
cd "$(dirname "$0")/.."
toolchain="$HOME/.blood/toolchains/v$(sed -n 's/.*toolchain: "\(.*\)".*/\1/p' package.blood)"
rm -rf dist && mkdir dist

pack() { # pack NAME: compares and packs what the environment asks for.
    for profile in plain extras; do
        tools/parity.py --profile "$profile"
        .venv-extras/bin/python tools/flow_gate.py --profile "$profile" | tail -1
        .venv-extras/bin/python tools/python_gate.py --quick --jobs 4 --profile "$profile" --programs build | tail -1
        suffix=$([ "$profile" = extras ] && echo -extras || true)
        folder="bloody-secrets$suffix-$1"
        mkdir -p "dist/$folder/licenses/blood"
        cp "build/$profile/detect-secrets" "build/$profile/detect-secrets-hook" LICENSE THIRD-PARTY-NOTICES.md "dist/$folder/"
        cp licenses/*.txt "dist/$folder/licenses/"
        cp "$toolchain/LICENSE" "$toolchain/THIRD-PARTY-NOTICES.md" "dist/$folder/licenses/blood/"
        tar -C dist --sort=name --owner=0 --group=0 --numeric-owner -czf "dist/$folder.tar.gz" "$folder"
        rm -r "dist/$folder"
    done
}

# The plain names are static programs. With `-glibc`, `BLOOD_NO_RELR` keeps out what needs glibc 2.36, which
# Ubuntu 22.04 doesn't have.
case "$(uname -sm)" in
    'Linux x86_64')
        export BLOOD_CC="${BLOOD_CC:-clang-19}"
        DS_TARGET=x86_64-unknown-linux-musl pack x86_64-linux
        BLOOD_NO_RELR=1 pack x86_64-linux-glibc
        ;;
    'Linux aarch64')
        # The default needs Armv8.2, so it stops at once on a Raspberry Pi 4, and is no faster on a new CPU.
        export BLOOD_CC="${BLOOD_CC:-clang-19}" BLOOD_CPU=generic
        DS_TARGET=aarch64-unknown-linux-musl pack aarch64-linux
        BLOOD_NO_RELR=1 pack aarch64-linux-glibc
        ;;
    'Darwin arm64')
        export BLOOD_CC="${BLOOD_CC:-clang}"
        pack aarch64-macos
        ;;
    *) echo "no release for $(uname -sm)" >&2; exit 1 ;;
esac
