#!/usr/bin/env bash
# TEST-T031: list every case whose verdict a change moves, before review.
#
# Usage: scripts/verdict-report.sh [BASE]   (BASE defaults to origin/main)
#
# Runs the head's tests/cases.json, fixtures and specification runner through
# the base's verifier and through the head's, once as written and once with
# `--signatures any` added after `verify` (a case that already sets
# `--signatures` keeps its own), and prints each case whose exit code, `ok`,
# error code or stage moves, REJECT-TO-ACCEPT first. Offline, like every test.
#
# The base is the merge-base of BASE and HEAD, so changes merged to BASE after
# the branch point are not reported as the PR's.
#
# It compares only what the cases run: a case the runner does not run (one
# that would use the built-in CRL source) is counted, not compared, and a
# fixture no case reads is not covered (TEST-T032). The head's runner is
# built against the base's library; if that does not compile (the PR changed
# an interface the runner uses), the base runs its own runner on the head's
# cases: that runner rejects the whole file if the head added a case field
# (the suite denies unknown fields); one older than TEST-T031 also loses its
# report on any panicking case and cannot run the `--signatures any` pass,
# which is then skipped with a message.
set -euo pipefail

base_ref="${1:-origin/main}"
root="$(git rev-parse --show-toplevel)"
if ! base_commit="$(git -C "$root" merge-base "$base_ref" HEAD 2>/dev/null)"; then
  echo "error: no merge-base of $base_ref and HEAD; fetch $base_ref (or deepen a shallow clone) and retry" >&2
  exit 1
fi
echo "base: merge-base of $base_ref and HEAD, $(git -C "$root" rev-parse --short "$base_commit")"
# What this run is made from, the working tree as it is now: `make pr-check`
# tells by it whether a pasted report is current.
inputs="$("$root/scripts/verdict-inputs.sh" "$root")"
echo "head: $(git -C "$root" rev-parse --short HEAD), inputs $inputs"
work="$root/target/verdict"
base_tree="$work/base"
mkdir -p "$work"
rm -f "$work"/*.json "$work"/*.log
git -C "$root" worktree remove --force "$base_tree" >/dev/null 2>&1 || true
rm -rf "$base_tree"
git -C "$root" worktree add -q --detach "$base_tree" "$base_commit"
trap 'git -C "$root" worktree remove --force "$base_tree" >/dev/null 2>&1 || true' EXIT

# The same inputs on both sides: the head's cases, fixtures and decision
# indexes (the runner checks every case's decision against docs/*.md); and,
# where it builds, the head's runner, so only the verifier differs.
rm -rf "$base_tree/tests/fixtures"
cp -R "$root/tests/fixtures" "$base_tree/tests/fixtures"
cp "$root/tests/cases.json" "$root/tests/cases.schema.json" "$base_tree/tests/"
# A base doc the head removed is set aside (a removed decision entry must not
# reappear), and put back for the base's own runner, which may include it.
mkdir -p "$work/base-only-docs" && rm -f "$work"/base-only-docs/*.md
for doc in "$base_tree"/docs/*.md; do
  [ -e "$root/docs/$(basename "$doc")" ] || mv "$doc" "$work/base-only-docs/"
done
cp "$root"/docs/*.md "$base_tree/docs/"
cp "$base_tree/tests/spec.rs" "$work/base-spec.rs"
rm -rf "$work/base-common" && cp -R "$base_tree/tests/common" "$work/base-common"
use_runner() { # head | base
  rm -rf "$base_tree/tests/common"
  if [ "$1" = head ]; then
    cp -R "$root/tests/common" "$base_tree/tests/common"
    cp "$root/tests/spec.rs" "$base_tree/tests/spec.rs"
  else
    cp -R "$work/base-common" "$base_tree/tests/common"
    cp "$work/base-spec.rs" "$base_tree/tests/spec.rs"
    cp "$work"/base-only-docs/*.md "$base_tree/docs/" 2>/dev/null || true
  fi
}
use_runner head

# The build directories persist between runs (target/verdict/target-*).
report() { # side, tree, report path, extra verify args
  local log="$work/$1-$(basename "$3" .json).log"
  # The run fails whenever a case's expectation moved; only the report counts.
  (cd "$2" && RSSIG_VERDICT_RUN=1 RSSIG_SPEC_REPORT="$3" RSSIG_SPEC_EXTRA_ARGS="$4" \
    CARGO_TARGET_DIR="$work/target-$1" \
    cargo test --locked --test spec cli_conforms_to_committed_json_specification \
      -- --exact >"$log" 2>&1) || true
  if [ ! -s "$3" ] && [ "$1" = base ] && grep -q 'could not compile' "$log"; then
    echo "note: the head's runner does not build against the base; using the base's own runner" >&2
    use_runner base
    (cd "$2" && RSSIG_VERDICT_RUN=1 RSSIG_SPEC_REPORT="$3" RSSIG_SPEC_EXTRA_ARGS="$4" \
      CARGO_TARGET_DIR="$work/target-$1" \
      cargo test --locked --test spec cli_conforms_to_committed_json_specification \
        -- --exact >"$log" 2>&1) || true
  fi
  if [ ! -s "$3" ]; then
    echo "error: the $1 run with '$4' wrote no report (build or runner failure); last lines of $log:" >&2
    tail -n 30 "$log" >&2
    exit 1
  fi
}

for pass in plain any; do
  extra=""
  [ "$pass" = any ] && extra="--signatures any"
  if [ -n "$extra" ] && ! grep -q RSSIG_SPEC_EXTRA_ARGS "$base_tree/tests/spec.rs"; then
    echo "== $pass ($extra): skipped, the base's own runner cannot add $extra"
    continue
  fi
  report base "$base_tree" "$work/base-$pass.json" "$extra"
  report head "$root" "$work/head-$pass.json" "$extra"
  echo "== $pass ${extra:+($extra)}"
  log="$work/compare-$pass.log"
  if ! (cd "$root" && RSSIG_VERDICT_BASE="$work/base-$pass.json" RSSIG_VERDICT_HEAD="$work/head-$pass.json" \
    CARGO_TARGET_DIR="$work/target-head" \
    cargo test --locked -q --test spec verdict_report -- --ignored --exact --nocapture >"$log" 2>&1); then
    echo "error: the comparison failed; last lines of $log:" >&2
    tail -n 30 "$log" >&2
    exit 1
  fi
  grep -E '^(REJECT-TO-ACCEPT|accept-to-reject|changed|only one side ran):|verdict change' "$log"
done
