#!/usr/bin/env bash
# Prints build=false when everything changed since BASE is documentation that no job reads, else
# build=true. Whenever that cannot be told (no base, git fails) the answer is build=true.
# Usage: needs-build.sh BASE   (a commit that is already fetched)
set -uo pipefail

base="${1:-}"
if [ -z "$base" ] || ! files=$(git diff --name-only --no-renames "$base" HEAD --); then
    echo 'build=true'
    exit 0
fi
build=false
[ -n "$files" ] || build=true
while IFS= read -r f; do
    case "$f" in
        docs/INSTALL.md) build=true ;; # packaged into the installer
        *.md | docs/* | .github/ISSUE_TEMPLATE/*) ;;
        '') ;;
        *) build=true ;;
    esac
done <<<"$files"
echo "build=$build"
