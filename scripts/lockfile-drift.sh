#!/bin/sh
# Usage: scripts/lockfile-drift.sh <crate-dir>
# <crate-dir> is absolute or relative to the repository root.
# Fails when a package that <crate-dir>/Cargo.lock shares with the root
# Cargo.lock has no version in common with it: the detached crate (fuzz/,
# limbo/, pkits/, references/) would then exercise dependencies that do not
# ship. A shared package may add a version of its own (a crate-only dependency can need another
# major). Resynchronize as docs/fuzzing.md describes.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd -P)
if [ $# -ne 1 ] || [ -z "$1" ]; then
    echo "usage: scripts/lockfile-drift.sh <crate-dir>" >&2
    exit 2
fi
case $1 in
    /*) crate=$1 ;;
    *) crate=$root/$1 ;;
esac
if [ "$(cd "$crate" 2>/dev/null && pwd -P)" = "$root" ]; then
    echo "lockfile-drift: $1 is the repository root, not a detached crate" >&2
    exit 2
fi
for lock in "$root/Cargo.lock" "$crate/Cargo.lock"; do
    [ -f "$lock" ] || { echo "lockfile-drift: no $lock" >&2; exit 2; }
done
versions() {
    awk '/^name = / { gsub(/"/, "", $3); name = $3 } /^version = / { gsub(/"/, "", $3); print name, $3 }' "$1" | sort -u
}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
versions "$root/Cargo.lock" > "$tmp/root"
versions "$crate/Cargo.lock" > "$tmp/crate"
drift=$(awk 'NR == FNR { root[$1] = root[$1] " " $2; seen[$1 " " $2] = 1; next }
    $1 in root { mine[$1] = mine[$1] " " $2; if (($1 " " $2) in seen) shared[$1] = 1 }
    END { for (name in mine) if (!(name in shared)) print "  " name ": " crate mine[name] ", root" root[name] }' \
    crate="$(basename "$crate")" "$tmp/root" "$tmp/crate")
if [ -n "$drift" ]; then
    echo "$(basename "$crate")/Cargo.lock differs from the root Cargo.lock:" >&2
    echo "$drift" >&2
    echo "Resynchronize as described in docs/fuzzing.md (\"Maintenance\")." >&2
    exit 1
fi
