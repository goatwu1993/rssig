#!/usr/bin/env bash
# BUILD-T028: Cargo's RUSTC_WORKSPACE_WRAPPER for lint-doc-tests.sh, called as
# `<wrapper> <rustc> <arguments>`. For the build of a test target, which has
# `--test`, or `--cfg test` without a harness, rustdoc first reads the same crate with the same arguments,
# dev-dependencies linked, and its failure fails the build. Every call then
# runs rustc as Cargo asked.
set -euo pipefail

rustc="$1"
shift
test_target=
previous=
for argument in "$@"; do
  case "$previous $argument" in
    *" --test" | "--cfg test") test_target=1 ;;
  esac
  previous="$argument"
done
[ -n "$test_target" ] || exec "$rustc" "$@"

# rustdoc's `--test` runs doc tests, so it gets `--cfg test`; it writes no
# `--emit` output, its pages go to a directory of their own, and it refuses
# rustc's `-g`, `-O` and `-l`, which a caller's rustflags may hold.
arguments=()
skip=
crate=
out=
extra=
previous=
for argument in "$@"; do
  case "$previous" in
    --crate-name) crate="$argument" ;;
    --out-dir) out="$argument" ;;
    -C) case "$argument" in extra-filename=*) extra="${argument#*=}" ;; esac ;;
  esac
  previous="$argument"
  if [ -n "$skip" ]; then
    skip=
    continue
  fi
  case "$argument" in
    --test) arguments+=(--cfg test) ;;
    --emit | --out-dir | -l) skip=1 ;;
    --emit=* | -g | -O | -l*) ;;
    *) arguments+=("$argument") ;;
  esac
done
# A test target has no public API, so a link from a public item to a private
# one is nothing to warn of.
"${RUSTDOC:-rustdoc}" "${arguments[@]}" -o "$RSSIG_TEST_DOC_DIR/$$" \
  --document-private-items -D warnings -A rustdoc::private_intra_doc_links

# The copy's `#[test]` functions are dead code to rustc; `cargo clippy` checks
# the lints of the tree itself.
"$rustc" "$@" --cap-lints allow

# The script changes what it copies and links the rest, so a source read from
# outside the copy would pass with its `#[test]` docs unread. rustc's dep-info
# names each source on a line of its own, `path:`.
while IFS= read -r line; do
  case "$line" in
    *.rs:) ;;
    *) continue ;;
  esac
  source="${line%:}"
  source="${source//\\ / }"
  directory="$(cd -- "$(dirname -- "$source")" && pwd -P)"
  case "$directory/" in
    "$RSSIG_TEST_TREE"/*) ;;
    *)
      echo "error: $source is outside the copy of lint-doc-tests.sh, so its attributes are unchanged" >&2
      exit 1
      ;;
  esac
done <"$out/$crate$extra.d"
