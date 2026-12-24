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
[ "$missing" = 0 ]
(cd dist && sha256sum -- *.tar.gz > SHA256SUMS && cat SHA256SUMS)
if [ "${1:-}" = --dry-run ]; then echo "dry run: nothing published"; exit 0; fi
[ "${GITHUB_REF_TYPE:-}" = tag ] || { echo "only a tag can be released" >&2; exit 1; }
gh release create "$GITHUB_REF_NAME" dist/*.tar.gz dist/SHA256SUMS --repo "$GITHUB_REPOSITORY" --verify-tag \
    --title "$GITHUB_REF_NAME" --notes-file docs/RELEASE_NOTES.md
