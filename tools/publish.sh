#!/usr/bin/env bash
# tools/publish.sh [--dry-run]: publishes the archives in `dist`, from every machine, as the release of
# the tag in GITHUB_REF_NAME. Stops if one is missing.
set -euo pipefail
cd "$(dirname "$0")/.."
missing=0
for platform in x86_64-linux x86_64-linux-static aarch64-linux aarch64-linux-static aarch64-macos; do
    for extras in '' -extras; do
        file="bloody-secrets$extras-$platform.tar.gz"
        [ -s "dist/$file" ] || { echo "missing: $file" >&2; missing=1; }
    done
done
# The Python package. A job of its own in the release workflow puts these on PyPI, too.
for platform in manylinux_2_17_x86_64 musllinux_1_2_x86_64 manylinux_2_17_aarch64 musllinux_1_2_aarch64 macosx_11_0_arm64; do
    ls dist/bloody_secrets-*-"$platform"*.whl > /dev/null || missing=1
done
[ "$missing" = 0 ]
(cd dist && sha256sum -- *.tar.gz *.whl > SHA256SUMS && cat SHA256SUMS)
if [ "${1:-}" = --dry-run ]; then echo "dry run: nothing published"; exit 0; fi
[ "${GITHUB_REF_TYPE:-}" = tag ] || { echo "only a tag can be released" >&2; exit 1; }
gh release create "$GITHUB_REF_NAME" dist/*.tar.gz dist/*.whl dist/SHA256SUMS --repo "$GITHUB_REPOSITORY" --verify-tag \
    --title "$GITHUB_REF_NAME" --notes-file docs/RELEASE_NOTES.md
