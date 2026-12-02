#!/bin/sh
# Consistency checks that need no fuzzing toolchain:
#   1. targets.txt, fuzz_targets/*.rs and the Cargo.toml [[bin]] names agree;
#   2. every package shared with the root Cargo.lock resolves to a version the
#      root also uses, so fuzzing exercises the dependencies that ship
#      (scripts/lockfile-drift.sh, which `make limbo-lint` runs for limbo/ too).
set -eu
cd "$(dirname "$0")"

listed=$(sed -e 's/#.*//' -e '/^[[:space:]]*$/d' targets.txt | cut -d' ' -f1 | sort)
sources=$(for file in fuzz_targets/*.rs; do basename "$file" .rs; done | sort)
bins=$(awk '/^\[\[bin\]\]/ { bin = 1; next } bin && /^name = / { gsub(/"/, "", $3); print $3; bin = 0 }' Cargo.toml | sort)

status=0
if [ "$listed" != "$sources" ] || [ "$listed" != "$bins" ]; then
    echo "fuzz targets disagree:" >&2
    echo "  targets.txt:    $(echo $listed)" >&2
    echo "  fuzz_targets/:  $(echo $sources)" >&2
    echo "  Cargo.toml:     $(echo $bins)" >&2
    status=1
fi

../scripts/lockfile-drift.sh "$(pwd)" || status=1
exit $status
