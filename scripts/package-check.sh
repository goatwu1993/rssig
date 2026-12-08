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
probe_error=$(mktemp)
trap 'rm -f "$probe_error"' EXIT
trap 'rm -f "$probe_error"; exit 129' HUP
trap 'rm -f "$probe_error"; exit 130' INT
trap 'rm -f "$probe_error"; exit 143' TERM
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
