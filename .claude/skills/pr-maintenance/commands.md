# Commands for a pull request

The `gh api` and `git` form of each step the `take-task` and
`pr-maintenance` skills name. Where an environment refuses one (some refuse
`gh pr`), its own instructions say what to use. `<n>` is the pull request's
number, `<branch>` its branch.

```sh
# The repository, as owner/name, from the remote. Files these steps write go
# outside the checkout, and the title is the commit's subject.
slug="$(git remote get-url origin | sed -E 's#\.git$##; s#^.*[:/]([^/:]+/[^/]+)$#\1#')"
work="$(mktemp -d)"
title="$(git log -1 --format=%s)"

# List the open pull requests, drafts included; a task is held when a title
# names its ID. `make status` prints those that name a task.
gh api "repos/$slug/pulls?state=open&per_page=100" \
  --jq '.[] | "#\(.number)\(if .draft then " (draft)" else "" end)  \(.title)"'

# The files of a pull request.
gh api "repos/$slug/pulls/<n>/files?per_page=100" --jq '.[].filename'

# The head is on the latest main: exit 0. For a high-risk pull request,
# before each push and, only on its turn (SKILL.md, "Merge"), the merge.
git fetch origin main && git merge-base --is-ancestor origin/main HEAD

# Whether GitHub reports a conflict with the base: `true` is none, `false`
# one, `null` not computed yet (ask again). A low-risk pull request merges
# without a rebase on `true`.
gh api "repos/$slug/pulls/<n>" --jq '.mergeable'

# The number of a branch's open pull request, and its description as it is
# now, to edit or to check.
gh api "repos/$slug/pulls?state=open&head=${slug%%/*}:<branch>" --jq '.[0].number'
gh api "repos/$slug/pulls/<n>" --jq '.body' > "$work/description.md"

# A rebase that may be list-only: a low-risk pull request's for a conflict, or
# a high-risk one's with no fix to push. It starts from the head last pushed,
# with nothing uncommitted. The first two lines after the fetch keep a low-risk
# one's fixes of a round that were amended here and not pushed, and their
# message.
git fetch origin <branch> && old="$(git rev-parse FETCH_HEAD)"
git diff --binary "$old" HEAD > "$work/fixes.patch"
git log -1 --format=%B > "$work/message"
git reset --hard "$old"
# Only when main took the number of a new task of the commit, whatever the
# rebase: before it, one run for each such task,
# the first one first (`git rebase --abort` leaves a rebase that showed it).
# It gives the task the next free number everywhere in the commit, its
# document and the message included, amends, and prints the pair for
# PR_CHECK_RENUMBERED and the row of the number table to keep in the rebase.
# It refuses a number that main has not taken. The pull request's title and
# description are renamed by hand. A branch from before the script runs
# main's: `git show origin/main:scripts/rename-task.sh | bash -s CRL-T012`.
scripts/rename-task.sh CRL-T012
git fetch origin main && git rebase origin/main
# When it stops at a conflict: edit each file to hold what both sides mean (in
# the number table, the row the script printed and main's rows of the scopes
# the commit does not change), leave no conflict mark, `git add` any file you
# made, and go on with
#   git add -u && GIT_EDITOR=true git rebase --continue

# Before the push of that rebase: the check for a reason that it needs a
# review round. With none it prints what was put together by hand in the
# lists, from git's own merge with its conflict marks to the head: read it.
# A high-risk commit that the rebase left unchanged (review-loop, "Stop")
# needs no check.
# PR_CHECK_RENUMBERED holds the new tasks renumbered, old=new, a blank
# between two; with none, leave it out. Of two new tasks where main took the
# first one's number, the first takes the number after the second, which
# keeps its own. The description is the one about to be sent, with no old
# number left in it, the ledger included (there the old number stands only
# in the pair, and main's task of that number is "main's entry"), and no
# verdict report made from other inputs (SKILL.md, "Title and description").
# A line `rebase: a review round is due` is the answer: the check still ends
# with `pr-check: passed`.
PR_CHECK_REBASED_FROM="$old" PR_CHECK_RENUMBERED="CRL-T012=CRL-T013" \
  PR_CHECK_DESCRIPTION="$work/description.md" make pr-check

# After that push, a low-risk one's fixes kept above, when there were any
# (`git apply` fails on an empty patch), for a push of their own. The first line is for a
# renumbered task alone: what was kept still has its old number, which
# main's task now has. When `git apply` fails or reports a conflict, nothing
# is committed: put the fixes in by hand from "$work/fixes.patch", leave no
# conflict mark, and `git add` each file the fixes add or move, which
# `commit -a` leaves out (`git apply --summary "$work/fixes.patch"` lists it
# as "create" or "rename"). Then run the last line's commit, and see
# `git status --short` print nothing. `CHANGELOG.md` merges by union with no
# conflict, here and in the rebase, and can keep a line the commit reworded or
# took out: read the lines of it that `make pr-check` prints.
sed -i 's/CRL-T012/CRL-T013/g; s/crl-t012/crl-t013/g' "$work/fixes.patch" "$work/message"
git apply --3way "$work/fixes.patch" &&
  git commit --amend -a -F "$work/message"

# To check a pushed rebase again, from the two heads in the ledger, by their
# full IDs, which a fetch needs: the later one on a branch, since the check
# of a head on none is not whole. It holds only while main still merges with
# that head.
old="$(gh api "repos/$slug/commits/<old-head>" --jq .sha)"
later="$(gh api "repos/$slug/commits/<later-head>" --jq .sha)"
git fetch origin "$old" "$later" && git checkout -B recheck "$later"
PR_CHECK_REBASED_FROM="$old" PR_CHECK_RENUMBERED="CRL-T012=CRL-T013" \
  PR_CHECK_DESCRIPTION="$work/description.md" make pr-check

# Push a new branch, then every later push of the one amended commit.
git push -u origin <branch>
git push --force-with-lease origin <branch>

# Open a draft. The description is written to "$work/description.md".
gh api "repos/$slug/pulls" -f title="$title" -f head=<branch> -f base=main \
  -F draft=true -F body=@"$work/description.md" --jq '.number'

# Edit the title and the description.
gh api -X PATCH "repos/$slug/pulls/<n>" -f title="$title" \
  -F body=@"$work/description.md" --jq '.html_url'

# Mark a draft ready for review: the first in a cloud session, where
# `gh pr` is refused, the second elsewhere.
gh api -X POST "repos/$slug/pulls/<n>/ccr/ready_for_review"
gh pr ready <n>

# Close a draft that lost its claim (the take-task skill, section 2).
gh api -X PATCH "repos/$slug/pulls/<n>" -f state=closed --jq '.state'

# The check runs of the head: status, conclusion, name.
gh api "repos/$slug/commits/$(git rev-parse HEAD)/check-runs?per_page=100" \
  --jq '.check_runs[] | "\(.status) \(.conclusion // "-") \(.name)"'

# Wait for CI before a round is judged and before the merge: until the newest
# run of each check of the head, or of the commit given, has completed, the
# fuzz job left out until it completes. A run that
# a newer one of the same name replaced (cancelled, it stays listed) is not
# read. Status 0 when each is `success`, 1 when one is not (a fuzz job that
# failed included), 2 when none had started after ten minutes or an hour
# passed.
wait_for_ci() {
  local minute found commit
  commit="${1:-$(git rev-parse HEAD)}"
  for minute in $(seq 1 60); do
    found="$(gh api "repos/$slug/commits/$commit/check-runs?per_page=100" \
      --jq '.check_runs | group_by(.name) | map(max_by(.id))[]
        | select(.name != "Fuzz all targets" or .status == "completed")
        | "\(.status) \(.conclusion // "-")"')"
    if [ -n "$found" ] && ! grep -qv '^completed ' <<<"$found"; then
      ! grep -qv '^completed success$' <<<"$found"
      return
    fi
    if [ -z "$found" ] && [ "$minute" -gt 10 ]; then return 2; fi
    sleep 60
  done
  return 2
}
wait_for_ci

# CI's verdict report for the head: the log of the job "Verdict report" from
# the report's first line to the line that ends it, without the time each
# log line starts with. Nothing, and status 1, until that job has finished
# and when it failed before the line that ends the report.
job="$(gh api "repos/$slug/commits/$(git rev-parse HEAD)/check-runs?per_page=100" \
  --jq '[.check_runs[] | select(.name == "Verdict report")] | max_by(.id) | .id // empty')"
gh api "repos/$slug/actions/jobs/$job/logs" | sed -E 's/^[0-9-]+T[0-9:.]+Z //' |
  awk '/^base: merge-base of / { on = 1 }
    /^verdict report: end$/ { printf "%s", text; ended = 1; exit }
    on { text = text $0 "\n" }
    END { exit !ended }'

# The merge turn (SKILL.md, "Merge"): the open pull requests that have it, by
# number (a draft's label counts for none), the label put on and taken off.
# One page is read, and a full one, which may not be all, is a failed read.
turn_holders() {
  gh api "repos/$slug/pulls?state=open&per_page=100" --jq '
    if length >= 100 then error("100 pull requests read, maybe not all") else .[] end
    | select((.draft | not) and any(.labels[]; .name == "merge-turn")) | .number'
}
gh api -X POST "repos/$slug/issues/<n>/labels" -f 'labels[]=merge-turn' --jq '.[].name'
gh api -X DELETE "repos/$slug/issues/<n>/labels/merge-turn" --jq '.[].name'

# Wait for the turn: the number, then the minutes with no holder after which
# to put the label on yourself, 10, or 0 when no session started yours.
# Status 0 when the pull request has the label, 1 when it is yours to put on,
# 2 after an hour with neither: tell the owner, and wait again. A failed read
# is not "no holder". Once it has the label, run `turn_holders`: when a lower
# number is there too, take yours off and wait again.
wait_for_turn() {
  local minute holders free=0
  for minute in $(seq 0 60); do
    if ! holders="$(turn_holders)" || { [ -n "$holders" ] && ! grep -qx "$1" <<<"$holders"; }; then
      free=0
    elif [ -n "$holders" ]; then return 0
    elif [ "$free" -ge "$2" ]; then return 1
    else free=$((free + 1)); fi
    sleep 60
  done
  return 2
}
wait_for_turn <n> 10

# Merge by squash with the head pinned: `sha` is the head you checked,
# and the merge is refused if the branch has moved. The subject is the title
# with the number; the body is the commit's own.
merge_by_squash() {
  git log -1 --format=%b > "$work/message.txt" &&
    gh api -X PUT "repos/$slug/pulls/<n>/merge" -f merge_method=squash \
      -f sha="$(git rev-parse HEAD)" -f commit_title="$title (#<n>)" \
      -F commit_message=@"$work/message.txt" --jq '.sha'
}
# A low-risk pull request runs the call alone:
#   merge_by_squash
# A high-risk one: the last check, that it alone has the turn, its head is
# this one and main has not moved, and the merge call as one command, never
# the call alone. Each new try runs all of it.
[ "$(turn_holders)" = "<n>" ] &&
  [ "$(gh api "repos/$slug/pulls/<n>" --jq '.head.sha')" = "$(git rev-parse HEAD)" ] &&
  git fetch origin main && git merge-base --is-ancestor origin/main HEAD &&
  merge_by_squash

# After a merge without a rebase: main's checks of the merge commit, `<sha>`
# being what the merge printed. The pull request's "Verdict report" job does
# not run on main. Status 1 is read from the list of check runs above, with
# `<sha>` for the head.
wait_for_ci <sha>

# Take over a pull request's branch (the take-task skill, section 7).
branch="$(gh api "repos/$slug/pulls/<n>" --jq '.head.ref')"
git fetch origin "$branch" && git checkout -B "$branch" FETCH_HEAD
```

The newest run of each check of the head must be green, and one that has
not started is not. "Fuzz all targets" is the fuzz job, the one that may still be running
at a merge (AGENTS.md, "Pre-1.0 flow"); "x509-limbo" runs only for the paths
`.github/workflows/limbo.yml` lists.

A description links the scope's block on the branch, which an amend does
not break, until the commit deletes the document and the description holds
the block itself:
`https://github.com/<owner>/<name>/blob/<branch>/docs/tasks/<id>.md#task-scope`.
