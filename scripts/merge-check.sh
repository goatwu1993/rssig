#!/usr/bin/env bash
# BUILD-T070: the repository checks on HEAD merged with current main, for the
# session that merges (pr-maintenance, "Merge"; docs/testing.md, "Checks
# before a push"). CI tests a pull request with the main its run started on: a
# check and a text that fails it can each pass and turn main red together.
#
# Usage: scripts/merge-check.sh   (one at a time in a checkout)
#
# The checks are the root package's `repository`, `manifest` and `spec` tests,
# but for the run of every case, which takes longer than all the rest. That run,
# and each check elsewhere of a document or of the source (in the engine, the
# CLI and the documents' own examples), is left to main's own run.
#
# Exit 0: they pass, or HEAD stands on current main, where CI's run is of the
# same tree. 1: cargo fails, in a check or before it, or git does not merge the two. 2: no
# answer, as when main moved while they ran or cargo did not start.
#
# The merge is a worktree, target/merge/tree, removed at the end. Its build
# directory, target/merge/build, stays for the next run. It is not the
# checkout's: Cargo gives both trees the same artifact names, and each would
# replace the other's. The dependencies are not optimised, as in
# `make lint-decoders`: these tests do not need it.
#
# CARGO names another program to run as cargo.
set -uo pipefail
export LC_ALL=C

no_answer() {
  echo "merge-check: no answer: $1"
  exit 2
}

root="$(git rev-parse --show-toplevel)" || no_answer "no checkout here"
work="$root/target/merge"
# Written out: a clone of one branch does not keep main by itself.
fetched=+refs/heads/main:refs/remotes/origin/main

git fetch --quiet origin "$fetched" || no_answer "main could not be fetched"
main="$(git rev-parse --verify origin/main)" || no_answer "there is no origin/main"
if git merge-base --is-ancestor "$main" HEAD; then
  echo "merge-check: HEAD stands on current main, $main: CI's run is the answer"
  exit 0
fi

# git's own merge, as in scripts/pr-check.sh.
merged="$(git -c merge.default=text -c core.attributesFile=/dev/null merge-tree --write-tree "$main" HEAD)"
case $? in
0) ;;
1)
  echo "merge-check: a conflict with main, $main: rebase"
  exit 1
  ;;
*) no_answer "git could not merge HEAD with $main (a git older than 2.38?)" ;;
esac
commit="$(git -c user.name=merge-check -c user.email=merge-check@example.invalid \
  commit-tree "$merged" -p "$main" -p HEAD -m "HEAD merged with main")" ||
  no_answer "git could not write the merge"

# One that a stopped run left goes first, locked or not.
remove_tree() {
  git worktree remove --force --force "$work/tree" >/dev/null 2>&1
  rm -rf "$work/tree"
}
remove_tree
trap remove_tree EXIT
git -c core.hooksPath=/dev/null worktree add --quiet --detach "$work/tree" "$commit" ||
  no_answer "git could not check the merge out"

echo "merge-check: the repository checks on HEAD merged with main, $main"
# Both directories: Cargo's configuration can name one for what it keeps while
# building, which the checkout would share. As arguments, not variables, which
# each cargo the tests start would take and mix its builds in.
(cd "$work/tree" && "${CARGO:-cargo}" test --quiet --locked --no-fail-fast \
  --target-dir ../build --config "build.build-dir='../build'" \
  --config 'profile.test.package."*".opt-level=0' --test repository --test manifest --test spec \
  -- --skip cli_conforms_to_committed_json_specification)
case $? in
0) ;;
# Cargo's own: a test that fails, a build, or a crate it could not get.
101)
  echo "merge-check: cargo fails on the merge, as above: rebase and fix it, unless main fails it by itself"
  exit 1
  ;;
*) no_answer "cargo did not run them" ;;
esac
git fetch --quiet origin "$fetched" || no_answer "main could not be fetched again"
[ "$(git rev-parse origin/main)" = "$main" ] || no_answer "main moved while they ran: run this again"
echo "merge-check: passed"
