#!/usr/bin/env bash
# DOC-T034: what GitHub Actions says of a commit and of main, for the session
# that merges (pr-maintenance, "Merge"; docs/testing.md, "Checks before a
# push").
#
# Usage: scripts/ci-state.sh wait [COMMIT]   (COMMIT defaults to HEAD)
#        scripts/ci-state.sh main
#        scripts/ci-state.sh verdicts PULL
#
# `wait` waits until the commit's run of `ci.yml` and every check of the
# commit have finished; a fuzz job may still run. Exit 0: the run and each
# newest check are `success`. 1: one is not, and is printed. A run on main that
# was cancelled, with a newer one of its workflow there, is no answer when
# nothing failed: the commit to read instead is printed.
# `main` reads the newest finished run of `ci.yml` for a push to main that was
# not cancelled. Exit 0: it passed. 1: it did not.
# `verdicts` prints the report the "Verdict report" job made for the head of
# the pull request PULL, and compares its description with it
# (`tests/repository/forms.rs`). Exit 0: `verdict_moves` names each move and no
# other, and nothing in the description is open. 1: it does not, no `covers` has
# a newly accepted case, or a question or an item is open.
# Exit 2, of each: no answer. No run started in ten minutes, an hour passed,
# the job has not passed, or GitHub could not be read.
#
# CI_STATE_GH names another program to run as `gh`, CI_STATE_PAUSE the seconds
# between two reads, and CI_STATE_FORM a program to run in place of cargo's
# build of the repository tests. The script's test uses all three.
set -uo pipefail
export LC_ALL=C

scripts="$(cd "$(dirname "$0")" && pwd -P)"
gh="${CI_STATE_GH:-gh}"
slug="$(git remote get-url origin | sed -E 's#\.git$##; s#^.*[:/]([^/:]+/[^/]+)$#\1#')"

# The checks of the commit $1, `<id> <status> <conclusion> <name>` a line.
# Fails when they could not be read, with 3 when GitHub has more than it gave.
checks_of() {
  local answer
  answer="$("$gh" api "repos/$slug/commits/$1/check-runs?per_page=100" \
    --jq '.total_count, (.check_runs[] | "\(.id) \(.status) \(.conclusion // "-") \(.name)")' 2>/dev/null)" ||
    return 1
  tail -n +2 <<<"$answer"
  [ "${answer%%$'\n'*}" = "$(tail -n +2 <<<"$answer" | grep -c .)" ] || return 3
}

# The runs on main of the workflow $1, of the event $2 or of all, the newest
# first: `<event> <status> <conclusion> <commit> <address>` a line. A fork's
# branch may be named `main` too: its pull request's run is no run on main.
runs_on_main() {
  "$gh" api "repos/$slug/actions/workflows/$1/runs?branch=main&per_page=100${2:+&event=$2}" \
    --jq '.workflow_runs[] | "\(.event) \(.status) \(.conclusion // "-") \(.head_sha) \(.html_url)"' 2>/dev/null |
    awk -v event="${2:-}" 'event ? $1 == event : $1 != "pull_request"'
}

# Whether a run of the workflow $1 on main (of the event $3, or of any) is
# newer than that of the commit $2, whose cancelled run then says nothing:
# prints the commit to read. Fails with 1 when none is, 2 when none was read.
replaced() {
  local newest
  newest="$(runs_on_main "$1" "${3:-}" | awk 'NR == 1 { print $4 }')"
  [ -n "$newest" ] || return 2
  [ "$newest" != "$2" ] || return 1
  echo "a newer run of $1 on main replaced that of $2: read $newest"
}

# Whether newer runs on main replaced each cancelled thing of the commit $1:
# the run of ci.yml, when its result $2 says so, and the checks $3. Prints the
# commit to read for each; fails as replaced does.
all_replaced() {
  local check files="" file one said=""
  [ "$2" = success ] || files="ci.yml"$'\n'
  while read -r check; do
    case "$check" in
    "") ;;
    *" completed cancelled x509-limbo") files+="limbo.yml"$'\n' ;;
    *" completed cancelled NIST PKITS") files+="pkits.yml"$'\n' ;;
    *" completed cancelled Fuzz all targets") files+="fuzz.yml"$'\n' ;;
    *" completed cancelled Release please") files+="release-please.yml"$'\n' ;;
    # A job of ci.yml: its run was cancelled, or it was by itself.
    *) [ "$2" = cancelled ] || return 1 ;;
    esac
  done <<<"$3"
  while read -r file; do
    # Only a push shares its group with the pushes of ci.yml; the runs of
    # another workflow on main share theirs, whatever started them.
    one="$(replaced "$file" "$1" "$([ "$file" != ci.yml ] || echo push)")" || return
    said+="$one"$'\n'
  done <<<"${files%$'\n'}"
  printf '%s' "$said"
}

wait_for() {
  local commit="$1" reads=0 runs checks event run result left
  while [ "$reads" -lt 60 ]; do
    [ "$reads" -eq 0 ] || sleep "${CI_STATE_PAUSE:-60}"
    reads=$((reads + 1))
    # A daily run on the same commit of main is not the commit's own.
    runs="$("$gh" api "repos/$slug/actions/workflows/ci.yml/runs?head_sha=$commit&per_page=100" \
      --jq '.workflow_runs[] | "\(.event) \(.status) \(.conclusion // "-")"' 2>/dev/null)" || continue
    read -r event run result <<<"$(awk '$1 == "push" || $1 == "pull_request" { print; exit }' <<<"$runs")"
    if [ -z "$run" ] && [ "$reads" -gt 10 ]; then
      echo "no run of ci.yml for $commit after ten minutes"
      return 2
    fi
    [ "$run" = completed ] || continue
    checks="$(checks_of "$commit")" || {
      [ $? -eq 3 ] || continue
      echo "$commit has more checks than one answer of GitHub holds"
      return 2
    }
    # The newest of each name.
    checks="$(sort -rn <<<"$checks" | awk 'NF {
      name = $0; sub(/^[^ ]+ [^ ]+ [^ ]+ /, "", name)
      if (!seen[name]++ && !(name == "Fuzz all targets" && $2 != "completed")) print }')"
    # What failed is said first: nothing newer takes it back.
    left="$(awk '$2 == "completed" && $3 != "success" && $3 != "cancelled"' <<<"$checks")"
    case "$result" in
    success | cancelled) ;;
    *) left="${left:-the run of ci.yml: $result}" ;;
    esac
    if [ -n "$left" ]; then
      printf 'not green: %s\n' "$left"
      return 1
    fi
    if grep -qv '^[0-9]* completed ' <<<"${checks:-0 completed }"; then continue; fi
    left="$(grep ' completed cancelled ' <<<"$checks")" || left=""
    if [ -z "$left" ] && [ "$result" = success ]; then
      # The run has jobs, so an answer without a check is none.
      [ -n "$checks" ] || continue
      return 0
    fi
    if [ "$event" = push ]; then
      all_replaced "$commit" "$result" "$left"
      case $? in 0) return 2 ;; 2) continue ;; esac
    fi
    printf 'not green: %s\n' "${left:-the run of ci.yml: $result}"
    return 1
  done
  echo "the checks of $commit did not finish, or could not be read, in an hour"
  return 2
}

main_state() {
  local newest
  newest="$(runs_on_main ci.yml push | awk '$2 == "completed" && $3 != "cancelled" { sub(/^[^ ]+ [^ ]+ /, ""); print; exit }')"
  if [ -z "$newest" ]; then
    echo "no finished run on main could be read"
    return 2
  fi
  echo "main: $newest"
  [ "${newest%% *}" = success ]
}

verdicts() {
  local pull head job report work said
  pull="$("$gh" api "repos/$slug/pulls/$1" --jq '"\(.head.sha)\n\(.body // "")"' 2>/dev/null)" || pull=""
  head="${pull%%$'\n'*}"
  if [ -z "$head" ]; then
    echo "the pull request $1 could not be read"
    return 2
  fi
  job="$(checks_of "$head" | sort -rn | awk '/^[0-9]+ [^ ]+ [^ ]+ Verdict report$/ && !seen++ && $3 == "success" { print $1 }')" || job=""
  # The log, without its times, from the report's first line to its last.
  if [ -z "$job" ] || ! report="$("$gh" api "repos/$slug/actions/jobs/$job/logs" 2>/dev/null |
    tr -d '\r' | sed -E 's/^[0-9-]+T[0-9:.]+Z //' |
    awk '/^base: merge-base of / { on = 1 }
      /^verdict report: end$/ { ended = on; on = 0 }
      on
      END { exit !ended }')"; then
    echo "no \"Verdict report\" job has passed for $head, or its log could not be read"
    return 2
  fi
  printf '%s\n' "$report"
  work="$(mktemp -d)" || return 2
  printf '%s\n' "${pull#*$'\n'}" >"$work/description"
  printf '%s\n' "$report" >"$work/report"
  local run=(cargo test --quiet --locked --manifest-path "$scripts/../Cargo.toml" --test repository --)
  [ -z "${CI_STATE_FORM:-}" ] || run=("$CI_STATE_FORM")
  said="$(CI_STATE_DESCRIPTION="$work/description" CI_STATE_REPORT="$work/report" "${run[@]}" \
    --ignored --exact --nocapture forms::the_description_given_names_the_reports_moves 2>&1)"
  rm -rf "$work"
  if ! grep -qx 'verdicts: read' <<<"$said"; then
    echo "the description could not be compared with the report"
    return 2
  fi
  ! grep '^verdicts: problem: ' <<<"$said"
}

case "${1:-}" in
wait) wait_for "$(git rev-parse "${2:-HEAD}")" ;;
main) main_state ;;
verdicts) verdicts "${2:?the number of the pull request}" ;;
*)
  echo "usage: scripts/ci-state.sh wait [COMMIT] | main | verdicts PULL" >&2
  exit 2
  ;;
esac
