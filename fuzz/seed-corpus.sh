#!/bin/sh
# Copy committed fixtures into each target's local (git-ignored) corpus.
# Fixtures are inert data: this never executes, opens or installs them.
# Fixtures named in seed-exclude.txt are not copied, and a file with their
# exact bytes is deleted from every existing corpus directory, whatever it is
# called (a restored CI corpus can hold minimized inputs named by hash).
# `seed-corpus.sh purge` only does the deleting.
set -eu
case "${1:-}" in
'' | purge) ;;
*) echo "usage: seed-corpus.sh [purge]" >&2; exit 2 ;;
esac
cd "$(dirname "$0")"
[ "${1:-}" = purge ] || ./check.sh
fixtures=../tests/fixtures
exclude=seed-exclude.txt
[ -f "$exclude" ] || { echo "seed-corpus.sh: missing $exclude" >&2; exit 1; }

# The excluded file names, one per line.
excluded=$(tr -d '\r' <"$exclude" | sed -e '/^[[:space:]]*#/d' -e '/^[[:space:]]*$/d' |
    while read -r name _reason || [ -n "$name" ]; do printf '%s\n' "$name"; done)

# Delete from every existing corpus the files that equal an excluded fixture
# (only files of the fixture's size are compared).
for name in $excluded; do
    [ -f "$fixtures/$name" ] || { echo "seed-corpus.sh: no fixture $name" >&2; exit 1; }
    bytes=$(wc -c <"$fixtures/$name" | tr -d ' ')
    if [ -d corpus ]; then
        find corpus/ -type f -size "${bytes}c" -exec cmp -s {} "$fixtures/$name" \; -delete -print
    fi
done
[ "${1:-}" = purge ] && exit 0

newline='
'
sed -e 's/#.*//' -e '/^[[:space:]]*$/d' targets.txt | while read -r target extensions || [ -n "$target" ]; do
    mkdir -p "corpus/$target"
    for extension in $extensions; do
        for file in "$fixtures"/*."$extension"; do
            case "$newline$excluded$newline" in
            *"$newline${file##*/}$newline"*) continue ;;
            esac
            if [ -f "$file" ]; then cp "$file" "corpus/$target/"; fi
        done
    done
    echo "$target: $(find "corpus/$target" -type f | wc -l | tr -d ' ') inputs"
done
