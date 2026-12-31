#!/usr/bin/env bash
# Runs a command once for each fuzz target, so many at a time:
#   fuzz/each-target.sh <at a time> <command, with {} for the target> < targets
# Every target gets its turn whatever another does; the failed ones are named at
# the end. Each line of output starts with its target, as it is written, so the
# log of a cancelled run has what its targets found.
set -euo pipefail

if [ "${1:-}" = --one ]; then
  passed="$2" target="${!#}"
  command=()
  for word in "${@:3:$#-3}"; do
    if [ "$word" = "{}" ]; then word="$target"; fi
    command+=("$word")
  done
  # The lock keeps a line whole: an input libFuzzer prints is one line, longer
  # than a pipe takes at once.
  if "${command[@]}" 2>&1 | perl -e '
      my ($target, $lock) = @ARGV;
      open(my $held, ">", $lock) or die "$lock: $!";
      $| = 1;
      while (my $line = <STDIN>) {
        $line .= "\n" unless $line =~ /\n\z/;
        flock($held, 2) or die "$lock: $!";
        print "$target: $line";
        flock($held, 8);
      }' "$target" "$passed/.lock"; then
    : >"$passed/$target"
  fi
  exit 0
fi

at_a_time="${1:-}"
case "$at_a_time" in
'' | 0* | *[!0-9]*) echo "each-target.sh: not a number of targets at a time: '$at_a_time'" >&2; exit 2 ;;
esac
shift
targets="$(cat)"
[ -n "$targets" ] || { echo "each-target.sh: no targets" >&2; exit 2; }
passed="$(mktemp -d)"
trap 'rm -rf "$passed"' EXIT

# A target has passed only when its file says so: a run that was killed has none.
xargs -n 1 -P "$at_a_time" "$BASH" "$0" --one "$passed" "$@" <<<"$targets" || true
failed=
for target in $targets; do
  [ -e "$passed/$target" ] || failed="$failed $target"
done
[ -z "$failed" ] || { echo "fuzz targets failed:$failed"; exit 1; }
