#!/usr/bin/env bash
# tools/release_try.sh: starts the programs of the archives in `dist` that are for this kind of machine,
# on the oldest systems they promise to run on.
set -euo pipefail
cd "$(dirname "$0")/.."
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# The gibberish filter of the extras lets this one through.
echo 'password = "Xk9vQ2mZ7rTp4LwB"' > "$work/sample.py"

unpack() { rm -rf "$work/b" && mkdir "$work/b" && tar -C "$work/b" --strip-components=1 -xzf "dist/$1.tar.gz"; }

check() { # check PROGRAM...: a scan has to find the secret, and the hook has to refuse it.
    (cd "$work" && "$@/detect-secrets" scan -n sample.py | grep -q '"Secret Keyword"')
    if (cd "$work" && "$@/detect-secrets-hook" -n sample.py > /dev/null); then echo "the hook found nothing" >&2; return 1; fi
}

try() { # try ARCHIVE IMAGE...
    unpack "$1"
    for image in "${@:2}"; do
        echo "$1 on $image"
        check docker run --rm --network none -v "$work/b:/b:ro" -v "$work/sample.py:/w/sample.py:ro" -w /w "$image" /b
    done
}

for extras in '' -extras; do
    case "$(uname -sm)" in
        'Linux x86_64')
            try "bloody-secrets$extras-x86_64-linux-static" ubuntu:20.04 debian:11 alpine:3.20 fedora:41
            try "bloody-secrets$extras-x86_64-linux" ubuntu:22.04 debian:12 fedora:41
            ;;
        'Linux aarch64')
            try "bloody-secrets$extras-aarch64-linux-static" ubuntu:20.04 debian:11 alpine:3.20 fedora:41
            for kind in linux linux-static; do
                unpack "bloody-secrets$extras-aarch64-$kind"
                echo "bloody-secrets$extras-aarch64-$kind on the processor of a Raspberry Pi 4"
                check qemu-aarch64-static -cpu cortex-a72 "$work/b"
            done
            try "bloody-secrets$extras-aarch64-linux" ubuntu:22.04 debian:12 fedora:41
            ;;
        'Darwin arm64')
            unpack "bloody-secrets$extras-aarch64-macos"
            echo "bloody-secrets$extras-aarch64-macos on macOS $(sw_vers -productVersion)"
            codesign --verify --strict "$work/b/detect-secrets" "$work/b/detect-secrets-hook"
            check "$work/b"
            ;;
    esac
done

# try_wheel WHEEL IMAGE...: installs the Python package and scans with it. Only this needs the network, for PyYAML and
# requests.
try_wheel() {
    for image in "${@:2}"; do
        echo "$1 on $image"
        docker run --rm -v "$PWD/dist:/dist:ro" -v "$PWD/tools:/tools:ro" "$image" sh -c \
            "pip install -q --disable-pip-version-check --root-user-action=ignore /dist/$1 && python /tools/wheel_try.py && python /tools/api_host.py --calls 5000"
    done
}

cpu="$(uname -m)"
case "$(uname -s)" in
    Linux)
        # The first has glibc 2.28.
        try_wheel "$(basename dist/*-manylinux*_"$cpu".whl)" python:3.8-slim-buster python:3.14-slim-trixie
        try_wheel "$(basename dist/*-musllinux*_"$cpu".whl)" python:3.8-alpine python:3.14-alpine
        ;;
    Darwin)
        python3 -m venv "$work/venv"
        "$work/venv/bin/pip" install -q --disable-pip-version-check dist/*-macosx_*.whl
        "$work/venv/bin/python" tools/wheel_try.py
        ;;
esac
