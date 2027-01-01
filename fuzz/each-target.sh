#!/usr/bin/env bash
# Runs a command once for each fuzz target, so many at a time:
#   fuzz/each-target.sh <at a time> <seconds> <command, with {} for the target> < targets
# Every target gets its turn whatever another does; the failed ones are named at
# the end. Each line of output starts with its target, as it is written, so the
# log of a cancelled run has what its targets found.
# With seconds other than 0, the command is libFuzzer's, and is told by
# `-stop_file` to end that long after it has loaded its corpus: `-max_total_time`
# counts the loading, which can take all of it. `-reload=0`, since libFuzzer would
# else read the seeds just copied again, and run those it did not keep, as new
# ones. A target that tried no new input has failed.
set -euo pipefail

if [ "${1:-}" = --one ]; then
  passed="$2" seconds="$3" target="${!#}"
  command=()
  for word in "${@:4:$#-4}"; do
    if [ "$word" = "{}" ]; then word="$target"; fi
    command+=("$word")
  done
  stop="$passed/$target.stop"
  if [ "$seconds" -ne 0 ]; then command+=(-reload=0 "-stop_file=$stop"); fi
  # The lock keeps a line whole: an input libFuzzer prints is one line, longer
  # than a pipe takes at once.
  if "${command[@]}" 2>&1 | perl -e '
      my ($target, $lock, $seconds, $stop) = @ARGV;
      $seconds += 0;
      my ($loaded, $new);
      $SIG{ALRM} = sub {
        open(my $file, ">", $stop) or die "$stop: $!";
        print $file "stop\n";
      };
      open(my $held, ">", $lock) or die "$lock: $!";
      $| = 1;
      sub say_whole {
        # The alarm can interrupt the wait for the lock.
        until (flock($held, 2)) { die "$lock: $!" unless $!{EINTR}; }
        print "$target: $_[0]";
        flock($held, 8);
      }
      while (my $line = <STDIN>) {
        $line .= "\n" unless $line =~ /\n\z/;
        say_whole($line);
        next unless $seconds;
        if (!defined $loaded && $line =~ /^#(\d+)\s+INITED /) {
          $loaded = $1;
          alarm $seconds;
        }
        $new = defined $loaded && $1 > $loaded if $line =~ /^Done (\d+) runs in /;
      }
      if (defined $new && !$new) {
        say_whole("tried no input but those of its corpus\n");
        exit 1;
      }' "$target" "$passed/.lock" "$seconds" "$stop"; then
    : >"$passed/$target"
  fi
  exit 0
fi

at_a_time="${1:-}"
case "$at_a_time" in
'' | 0* | *[!0-9]*) echo "each-target.sh: not a number of targets at a time: '$at_a_time'" >&2; exit 2 ;;
esac
seconds="${2:-}"
case "$seconds" in
'' | *[!0-9]*) echo "each-target.sh: not a number of seconds: '$seconds'" >&2; exit 2 ;;
esac
shift 2
targets="$(cat)"
[ -n "$targets" ] || { echo "each-target.sh: no targets" >&2; exit 2; }
passed="$(mktemp -d)"
trap 'rm -rf "$passed"' EXIT

# A target has passed only when its file says so: a run that was killed has none.
xargs -n 1 -P "$at_a_time" "$BASH" "$0" --one "$passed" "$seconds" "$@" <<<"$targets" || true
failed=
for target in $targets; do
  [ -e "$passed/$target" ] || failed="$failed $target"
done
[ -z "$failed" ] || { echo "fuzz targets failed:$failed"; exit 1; }
