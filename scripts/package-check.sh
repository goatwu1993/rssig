#!/bin/sh
# BUILD-T010: build each package from its packaged copy (what `cargo package`
# produces, not the workspace source), and the engine under every feature set
# in scripts/package-features.txt, so a file only one of those sets reads (an
# `include_bytes!`, `include_str!` or `#[path]` outside the crate) fails here
# instead of after publishing. It stops at the first build that fails. See
# docs/testing.md#packaged-crates.
#
# Usage: scripts/package-check.sh [cargo package flags...]
#   (`make package-check PACKAGE_FLAGS=--allow-dirty` passes them through).
# It runs Cargo from the repository root, so Cargo reads the repository's
# configuration whatever directory it is started from; relative paths in
# CARGO, RUSTC and CARGO_BUILD_RUSTC are the caller's, made absolute first.
# CARGO names the Cargo to run (default `cargo`), and may be several words
# (`cargo +1.89.0`): the first is the program, a path that may hold blanks
# only when CARGO is that path alone; the rest are split on blanks.
#
# The no_std sets are built only where the rustc of Cargo's toolchain has
# thumbv7em-none-eabi: RUSTC, else CARGO_BUILD_RUSTC, else the `rustc` beside
# CARGO's first word when that is a path (as Cargo itself exports it), else
# `rustc` on PATH. A `+toolchain` right after CARGO's first word reaches it
# as RUSTUP_TOOLCHAIN, as rustup passes it to the rustc Cargo runs. Where
# that rustc cannot be asked, the skip message gives its error. A
# `build.rustc` in a Cargo config is not read. tests/repository/release.rs
# runs this script with stand-ins for Cargo and rustc
# (`the_package_check_script_builds_each_set_with_cargos_toolchain`).
#
# BUILD-T020: Cargo runs with a private CARGO_HOME, <target dir>/package-check-home
# (CARGO_TARGET_DIR, else target/), so a package an earlier run extracted into
# a registry (an old `rssig-engine-0.2.0` under `registry/src`, which `cargo
# package` then built against instead of the one just packaged) cannot be
# read: the extractions of rssig's own packages in that home are removed
# before every run. It stays between runs, so the dependencies extracted into
# it keep their source paths and are not rebuilt each time. It holds links to
# the caller's registry index and downloaded crates, so a run needs no more
# network than before, and to the caller's Cargo configuration; the caller's
# own CARGO_HOME (default ~/.cargo) is never written through its `src`.
set -eu
# No pathname expansion: CARGO's words and the set names split, never glob.
set -f
cargo=${CARGO:-cargo}
# CDPATH would make `cd` print the directory, and search it for a relative one.
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
sets=$root/scripts/package-features.txt
no_std_target=thumbv7em-none-eabi

# A path relative to the caller's directory made absolute; a bare name (looked
# up on PATH) or an absolute path as given.
absolute() {
    case $1 in
        /*) printf '%s' "$1" ;;
        */*) printf '%s/%s' "$PWD" "$1" ;;
        *) printf '%s' "$1" ;;
    esac
}

# CARGO as the program and its words: the whole of CARGO when it names an
# existing file (a path with blanks), else its first word and the rest.
if [ -f "$cargo" ]; then
    cargo_program=$cargo cargo_words=
else
    # shellcheck disable=SC2086
    cargo_program=$(set -- $cargo && printf '%s' "$1")
    # shellcheck disable=SC2086
    cargo_words=$(set -- $cargo && shift && for word; do printf '%s ' "$word"; done)
fi
cargo_program=$(absolute "$cargo_program")
# Cargo reads these too, from the root.
if [ -n "${RUSTC:-}" ]; then
    RUSTC=$(absolute "$RUSTC")
    export RUSTC
fi
if [ -n "${CARGO_BUILD_RUSTC:-}" ]; then
    CARGO_BUILD_RUSTC=$(absolute "$CARGO_BUILD_RUSTC")
    export CARGO_BUILD_RUSTC
fi
# The caller's CARGO_HOME, and the private one's directory (CARGO_TARGET_DIR,
# else the root's target/), made absolute before the move to the root.
caller_home=${CARGO_HOME:-${HOME:-/nonexistent}/.cargo}
case $caller_home in
    /*) ;;
    *) caller_home=$PWD/$caller_home ;;
esac
target_dir=${CARGO_TARGET_DIR:-$root/target}
case $target_dir in
    /*) ;;
    *) target_dir=$PWD/$target_dir ;;
esac
# Cargo runs from the root: a relative CARGO_TARGET_DIR must name the same
# directory to it as to the private home.
if [ -n "${CARGO_TARGET_DIR:-}" ]; then
    CARGO_TARGET_DIR=$target_dir
fi
cd "$root"

# One Cargo command, logged as run.
run() {
    printf 'package-check: %s %s%s\n' "$cargo_program" "$cargo_words" "$*" >&2
    # The words unquoted, so they split as the Makefile's recipe did.
    # shellcheck disable=SC2086
    "$cargo_program" $cargo_words "$@"
}

# The sets of one kind in $sets, one per line, `-` for none.
sets_of() {
    while read -r kind set _; do
        if [ "$kind" = "$1" ]; then printf '%s\n' "$set"; fi
    done <"$sets"
}

# One packaged build of the engine: `--no-default-features` with the set $1
# (`-` for none), then the remaining arguments.
build() {
    features=$1
    shift
    if [ "$features" = - ]; then
        run package -p rssig-engine --locked --no-default-features "$@"
    else
        run package -p rssig-engine --locked --no-default-features --features "$features" "$@"
    fi
}

# The probe's error file lives in a temporary directory, removed however the
# script ends.
work=$(mktemp -d)
probe_error=$work/probe-error
trap 'rm -rf "$work"' EXIT
trap 'rm -rf "$work"; exit 129' HUP
trap 'rm -rf "$work"; exit 130' INT
trap 'rm -rf "$work"; exit 143' TERM
CARGO_HOME=$target_dir/package-check-home
mkdir -p "$CARGO_HOME/registry"
# What an earlier run extracted of rssig's own packages is stale; every other
# extraction is a published crate, which never changes.
if [ -d "$CARGO_HOME/registry/src" ]; then
    find "$CARGO_HOME/registry/src" -mindepth 2 -maxdepth 2 -name 'rssig-*' -exec rm -rf {} +
fi
# The links follow the caller's home as it is now. A real directory there is
# what Cargo downloaded when the caller had no registry; it stays unless the
# caller has one now. When the caller's CARGO_HOME is the private home itself
# (exported to inspect a run by hand), there is nothing to link, and linking
# would delete what it holds and link it to itself.
caller_real=$(CDPATH='' cd -- "$caller_home" 2>/dev/null && pwd -P) || caller_real=
if [ "$caller_real" != "$(CDPATH='' cd -- "$CARGO_HOME" && pwd -P)" ]; then
    for entry in registry/index registry/cache config.toml config credentials.toml credentials; do
        if [ -L "$CARGO_HOME/$entry" ]; then
            rm -f "${CARGO_HOME:?}/$entry"
        fi
        if [ -e "$caller_home/$entry" ]; then
            rm -rf "${CARGO_HOME:?}/$entry"
            ln -s "$caller_home/$entry" "$CARGO_HOME/$entry"
        fi
    done
fi
export CARGO_HOME

run package --workspace --locked "$@"
run package -p rssig-engine --locked --all-features "$@"
for set in $(sets_of host); do
    build "$set" "$@"
done

# A `+toolchain` only right after Cargo, the one place rustup reads one.
# shellcheck disable=SC2086
second=$(set -- $cargo_words && printf '%s' "${1-}")
case $second in
    +*) toolchain=${second#+} ;;
    *) toolchain= ;;
esac
if [ -n "${RUSTC:-}" ]; then
    rustc=$RUSTC
elif [ -n "${CARGO_BUILD_RUSTC:-}" ]; then
    rustc=$CARGO_BUILD_RUSTC
else
    case $cargo_program in
        */*) rustc=$(dirname "$cargo_program")/rustc ;;
        *) rustc=rustc ;;
    esac
fi
if [ -n "$toolchain" ]; then
    probe() { RUSTUP_TOOLCHAIN=$toolchain "$rustc" --print target-libdir --target "$no_std_target"; }
else
    probe() { "$rustc" --print target-libdir --target "$no_std_target"; }
fi
if libdir=$(probe 2>"$probe_error"); then
    answered=1
else
    answered=
fi
asked="$rustc${toolchain:+ (toolchain $toolchain)}"
no_std_sets=$(sets_of no_std)
if [ -n "$answered" ] && [ -n "$libdir" ] && [ -d "$libdir" ]; then
    for set in $no_std_sets; do
        build "$set" --target "$no_std_target" "$@"
    done
else
    # shellcheck disable=SC2086
    printf 'package-check: SKIPPED the engine for %s (sets: %s):\n' "$no_std_target" "$(echo $no_std_sets)" >&2
    if [ -z "$answered" ]; then
        printf '  %s could not be asked for its target-libdir:\n' "$asked" >&2
        sed 's/^/    /' "$probe_error" >&2
    elif [ -z "$libdir" ]; then
        printf '  %s printed no target-libdir\n' "$asked" >&2
    else
        printf '  %s has no such target; run `rustup target add %s`\n' "$asked" "$no_std_target" >&2
    fi
fi
