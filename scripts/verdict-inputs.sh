#!/usr/bin/env bash
# BUILD-T033: one digest of what `make verdict-report` is computed from, so
# that a report can be told to be current (scripts/pr-check.sh).
#
# Usage: scripts/verdict-inputs.sh ROOT [COMMIT]
#
# With a COMMIT, the digest of what it holds; with none, of the working tree
# of ROOT, new files included and ignored ones left out. The inputs are the
# verifier of both packages, the dependencies it is built from, and the cases,
# fixtures and specification runner. `docs/` and test-only sources (`tests.rs`
# and `tests/` under a `src/`, and `engine/tests/`) move no verdict and are
# left out.
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "usage: scripts/verdict-inputs.sh ROOT [COMMIT]" >&2
  exit 2
fi
root=$1
paths=(engine/src engine/Cargo.toml src Cargo.toml Cargo.lock tests/cases.json
  tests/cases.schema.json tests/fixtures tests/spec.rs tests/common)

if [ $# -ge 2 ]; then
  tree=$2
else
  # An index of its own: the caller's is not touched.
  scratch="$(mktemp -d)"
  trap 'rm -rf "$scratch"' EXIT
  export GIT_INDEX_FILE="$scratch/index"
  git -C "$root" read-tree HEAD
  # The changes to tracked files, and the new files among the inputs alone.
  git -C "$root" add -u -- .
  git -C "$root" ls-files -z -o --exclude-standard -- "${paths[@]}" |
    git -C "$root" update-index --add -z --stdin
  tree="$(git -C "$root" write-tree)"
fi
all="$(git -C "$root" ls-tree -r --full-tree "$tree" -- "${paths[@]}")"
tab="$(printf '\t')"
listed="$(grep -vE "$tab(engine/)?src/(.*/)?tests(\.rs$|/)" <<<"$all" || true)"
git -C "$root" hash-object --stdin <<<"$listed"
