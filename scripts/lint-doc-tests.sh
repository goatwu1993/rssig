#!/usr/bin/env bash
# BUILD-T028: rustdoc, warnings denied, on the docs of test code, which `cargo
# doc` never reads. Part of `make lint-doc` (docs/testing.md).
#
# Usage: scripts/lint-doc-tests.sh "<engine sets>" "<application sets>"
#
# Runs `cargo check --all-targets` on the workspace in the current directory,
# with every feature and then, for each set (`-` is no feature), on that
# package alone, rustdoc-test-wrapper.sh running rustdoc on each test target.
# It works on a copy under CARGO_TARGET_DIR, or `target`, changed where an attribute is
# first on its line. rustdoc, like any build without the test harness, drops a
# `#[test]` function, so there it is `#[cfg(test)]`, which keeps the function
# in a test build alone. rustdoc reads no doc of a function marked
# `#[doc(hidden)]`, nor of some other items, so that attribute comes off.
set -euo pipefail
# A caller's CDPATH makes `cd` print the directory it enters.
unset CDPATH

scripts="$(cd "$(dirname "$0")" && pwd -P)"
root="$(pwd -P)"
read -ra engine_sets <<<"${1-}"
read -ra app_sets <<<"${2-}"
read -ra cargo <<<"${CARGO:-cargo}"

# A program named by a path relative to the workspace is found from the copy.
absolute() {
  case "$1" in
    /*) printf '%s\n' "$1" ;;
    */*) printf '%s\n' "$root/$1" ;;
    *) printf '%s\n' "$1" ;;
  esac
}
cargo[0]="$(absolute "${cargo[0]}")"
[ -z "${RUSTC:-}" ] || RUSTC="$(absolute "$RUSTC")"
[ -z "${RUSTDOC:-}" ] || RUSTDOC="$(absolute "$RUSTDOC")"

# One directory for each workspace, since worktrees may share a target
# directory.
base="${CARGO_TARGET_DIR:-target}/lint-doc-tests/$(printf '%s' "$root" | cksum | cut -d ' ' -f1)"
mkdir -p "$base"
base="$(cd "$base" && pwd -P)"

# A fresh copy each run, so a file the tree no longer has is gone from it.
# The directories with Rust sources to strip and the files are copied, with
# their times; the other directories are linked.
tree="$base/tree"
# A second run would change the copy under the first one's Cargo, which could
# then read a source before its attributes are changed.
mkdir "$base/lock" 2>/dev/null || {
  echo "error: another run holds $base/lock; remove it if none is running" >&2
  exit 1
}
trap 'rmdir "$base/lock"' EXIT
rm -rf "$tree" "$base/doc"
mkdir "$tree" "$base/doc"
for entry in "$root"/* "$root"/.[!.]*; do
  [ -e "$entry" ] || continue
  name="${entry##*/}"
  case "$name" in
    target | .git) ;;
    src | engine | tests) cp -Rp "$entry" "$tree/$name" ;;
    *)
      if [ -d "$entry" ]; then
        ln -s "$entry" "$tree/$name"
      else
        cp -p "$entry" "$tree/$name"
      fi
      ;;
  esac
done
test_attribute='^([[:space:]]*)#\[test\]'
hidden_attribute='^([[:space:]]*)#\[doc\(hidden\)\]'
# Listed to a file, so that a failure of `find` fails the run.
find "$tree" -name '*.rs' -type f >"$base/sources"
while IFS= read -r file; do
  grep -qE "$test_attribute|$hidden_attribute" "$file" || continue
  sed -E -e "s/$test_attribute/\\1#[cfg(test)]/" -e "s/$hidden_attribute/\\1/" \
    "$file" >"$file.changed"
  mv "$file.changed" "$file"
done <"$base/sources"

cd "$tree"
export CARGO_TARGET_DIR="$base/target"
export RSSIG_TEST_DOC_DIR="$base/doc"
export RSSIG_TEST_TREE="$tree"
export RUSTC_WORKSPACE_WRAPPER="$scripts/rustdoc-test-wrapper.sh"
# A compiler cache would take the wrapper for the compiler.
export RUSTC_WRAPPER=
# The changed files are new each run, so incremental caches only take disk.
export CARGO_INCREMENTAL=0

check() {
  "${cargo[@]}" check --locked --all-targets --keep-going "$@"
}

echo "lint-doc: tests, the workspace with every feature"
check --workspace --all-features
# `${sets[@]+...}`: bash 3.2 takes an empty array for unset under `set -u`.
for set in ${engine_sets[@]+"${engine_sets[@]}"}; do
  echo "lint-doc: tests, rssig-engine --no-default-features, set $set"
  if [ "$set" = - ]; then
    check -p rssig-engine --no-default-features
  else
    check -p rssig-engine --no-default-features --features "$set"
  fi
done
for set in ${app_sets[@]+"${app_sets[@]}"}; do
  echo "lint-doc: tests, rssig --no-default-features --features $set"
  check -p rssig --no-default-features --features "$set"
done
