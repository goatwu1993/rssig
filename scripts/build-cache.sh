#!/usr/bin/env bash
# BUILD-T052: what the build cache of CI's jobs is named and what it holds
# (docs/testing.md, "The build cache"). The two actions under
# .github/actions/ run it; no make target and no session does.
#
# Usage: scripts/build-cache.sh key <job>
#        scripts/build-cache.sh strip
#        scripts/build-cache.sh restored <hit>
#        scripts/build-cache.sh share
#
# `key` prints the cache's name. It holds the job, since each job builds its
# own profiles and feature sets, and a digest of all that decides what the
# dependencies compile to: the runner's image, the compiler and Cargo, the
# variables both read, and the files listed below as the commit has them. A
# change to any of them names another cache.
#
# `strip` leaves in each build folder what Cargo built of the packages a
# registry supplies, as the lockfiles name them, and nothing else. So nothing
# made from the repository's own code is saved or restored.
#
# `restored`, after a restore, strips what a hit (`true`) brought, and after
# anything else removes the build folders and what Cargo downloaded, since a
# restore can break off half way.
#
# `share` copies target/debug to the build folders of the two sides of
# scripts/verdict-report.sh.
set -euo pipefail
unset CDPATH
export LC_ALL=C
cd "$(dirname "$0")/.."

# Every folder a job builds in. The actions save and restore the same ones;
# `target` holds those of `cargo llvm-cov` and scripts/lint-doc-tests.sh too.
folders=(target fuzz/target limbo/target pkits/target references/target)
lockfiles=(Cargo.lock fuzz/Cargo.lock limbo/Cargo.lock pkits/Cargo.lock references/Cargo.lock)

inputs() {
  echo "image ${ImageOS:-unknown}"
  rustc -vV
  cargo -V
  # Compiler flags and profile settings. The four groups left out say how
  # Cargo prints and downloads.
  env | grep -E '^(RUST|CARGO_)' | grep -vE '^CARGO_(TERM|HTTP|NET|REGISTRIES)_' | sort || true
  # The manifests with their profiles, the lockfiles, Cargo's configuration,
  # and what says which commands a job runs, with what flags.
  git ls-files -s -- '*Cargo.toml' '*Cargo.lock' .cargo rust-toolchain rust-toolchain.toml \
    .github/workflows/ci.yml .github/actions Makefile \
    scripts/build-cache.sh scripts/lint-doc-tests.sh scripts/package-check.sh \
    scripts/package-features.txt
}

key() {
  local all release
  # Into a variable first, so that a command that fails fails the step.
  all="$(inputs)"
  release="$(rustc -vV | sed -n 's/^release: //p')"
  echo "$all" >&2
  echo "build-$1-$(uname -s)-$(uname -m)-rustc-$release-$(git hash-object --stdin <<<"$all")"
}

# The packages of the lockfiles that name a source: all but the repository's.
external() {
  awk '/^\[\[package\]\]/ { name = "" }
    /^name = / { gsub(/"/, "", $3); name = $3 }
    /^source = / { print name }' "${lockfiles[@]}" | sort -u
}

# Cargo builds a package in `<profile>/build/<package>/<hash>`, where the folder
# `fingerprint` decides whether it compiles it again. Each such folder of an
# external package is moved out, and everything else goes. With a Cargo that
# builds elsewhere (1.97 does) nothing is left: a miss, never a wrong copy.
strip() {
  local folder unit work
  work="$(mktemp -d)"
  # shellcheck disable=SC2064
  trap "rm -rf '$work'" EXIT
  external >"$work/external"
  for folder in "${folders[@]}"; do
    [ -d "$folder" ] || continue
    find "$folder" -type d -name fingerprint -prune | awk -F/ -v names="$work/external" '
      BEGIN { while ((getline name < names) > 0) external[name] = 1 }
      $(NF - 3) == "build" && $(NF - 2) in external {
        print substr($0, 1, length($0) - length("/fingerprint"))
      }' >"$work/units"
    rm -rf "$folder.kept"
    mkdir "$folder.kept"
    while IFS= read -r unit; do
      mkdir -p "$folder.kept/$(dirname "${unit#"$folder"/}")"
      mv "$unit" "$folder.kept/${unit#"$folder"/}"
    done <"$work/units"
    rm -rf "$folder"
    mv "$folder.kept" "$folder"
    [ -s "$work/units" ] || echo "::warning::build cache: no dependency found in $folder"
    du -sh "$folder"
  done
}

clear_all() {
  local cargo="${CARGO_HOME:-$HOME/.cargo}"
  rm -rf "${folders[@]}" "$cargo/registry/index" "$cargo/registry/cache" "$cargo/git/db"
}

restored() {
  # A process of its own: `set -e` is off in a function whose status is read.
  if [ "$1" != true ] || ! "$BASH" scripts/build-cache.sh strip; then
    clear_all
  fi
}

share() {
  local side
  [ -d target/debug ] || return 0
  for side in base head; do
    mkdir -p "target/verdict/target-$side"
    # With its times, which Cargo compares.
    cp -Rp target/debug "target/verdict/target-$side/debug" || {
      rm -rf "target/verdict/target-$side"
      return 1
    }
  done
}

case "${1-}" in
  key) key "${2:?the job}" ;;
  strip) strip ;;
  restored) restored "${2-}" ;;
  share) share ;;
  *)
    echo "usage: scripts/build-cache.sh key <job> | strip | restored <hit> | share" >&2
    exit 2
    ;;
esac
