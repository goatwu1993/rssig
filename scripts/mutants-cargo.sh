#!/bin/sh
# BUILD-T081: the `cargo` that cargo-mutants calls in `make mutants`
# (tests/repository/mutants.rs). Each `cargo test` runs the quick tests first
# and then, when they pass, the slow ones, so that most mutants are caught
# before a slow test starts.
#
# The first build, of the copy with nothing changed, is followed by a run that
# times each test; one that fails there fails the build, and so ends the run.
# cargo-mutants then tests that copy in the two halves that every mutant meets,
# so a test that fails only in its half ends the run too.
#
# The list of slow tests decides the order alone: what the first half leaves
# out by `--skip`, the second has by the same names as filters.
#
# MUTANTS_CARGO is the real cargo, MUTANTS_TARGETS the targets to time, or
# nothing when the tests are not to be divided, MUTANTS_SLOW the file of the
# list, MUTANTS_KEY its first line when it is this run's, and
# MUTANTS_SLOW_SECONDS the time from which a test is slow.
set -eu

# For the tests and for cargo itself, which hands CARGO on.
export CARGO="$MUTANTS_CARGO"

listed() {
  [ "$(head -n 1 "$MUTANTS_SLOW" 2>/dev/null)" = "$MUTANTS_KEY" ]
}

# Ends as Cargo did. One that a signal ended is none of a mutant's outcomes, and
# its status alone would read as a test that fails.
ended() {
  [ "$1" -le 128 ] || kill -s "$(kill -l "$1")" $$
  exit "$1"
}

# The names of the slow tests.
time_each_test() {
  for argument in "$@"; do
    shift
    [ "$argument" = --no-run ] || set -- "$@" "$argument"
  done
  # Stable libtest times a test only under RUSTC_BOOTSTRAP. A runner sets it
  # for the test programs alone, so that no build sees it.
  status=0
  # shellcheck disable=SC2086
  "$CARGO" --config 'target."cfg(all())".runner = ["env", "RUSTC_BOOTSTRAP=1"]' \
    "$@" $MUTANTS_TARGETS -- -Z unstable-options --report-time >"$new.out" || status=$?
  if [ "$status" -ne 0 ]; then
    cat "$new.out" >&2
    exit "$status"
  fi
  sed -n -E 's/^test ([^ ]+)( - should panic)? \.\.\. ok <([0-9.]+)s>$/\3 \1/p' "$new.out" |
    awk -v slow="$MUTANTS_SLOW_SECONDS" '$1 + 0 >= slow + 0 { print $2 }' | sort -u
}

case " $* " in
  # What cargo-mutants asks before it has replaced the lists of another run.
  " metadata "* | " locate-project "*) exec "$CARGO" "$@" ;;
esac

# The run has its own lists by now, and none of its mutants has been tried. The
# file's key speaks for those lists, so another run's goes before a mutant that
# does not build can be put on one.
listed || rm -f "$MUTANTS_SLOW"

case " $* " in *" --no-run "*) "$CARGO" "$@" || ended $? ;; esac

if ! listed; then
  new="$MUTANTS_SLOW.$$"
  trap 'rm -f "$new" "$new.out"' EXIT
  trap 'exit 143' INT TERM
  echo "$MUTANTS_KEY" >"$new"
  [ -z "$MUTANTS_TARGETS" ] || time_each_test "$@" >>"$new"
  mv "$new" "$MUTANTS_SLOW"
fi

case " $* " in *" --no-run "*) exit 0 ;; esac

# The name of a test holds no blank.
slow="$(tail -n +2 "$MUTANTS_SLOW" | tr '\n' ' ')"
# With no name to filter by, a second half would be every test again.
[ -n "$slow" ] || exec "$CARGO" "$@"
skip=
for name in $slow; do
  skip="$skip --skip $name"
done
# shellcheck disable=SC2086
"$CARGO" "$@" -- $skip || ended $?
# shellcheck disable=SC2086
exec "$CARGO" "$@" -- $slow
