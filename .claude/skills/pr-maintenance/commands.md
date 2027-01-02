# Commands for a pull request

`<n>` is the pull request's number, `<branch>` its branch. Where an
environment refuses one (some refuse `gh pr`), its own instructions say what
to use.

```sh
# The repository as owner/name. Files go outside the checkout.
slug="$(git remote get-url origin | sed -E 's#\.git$##; s#^.*[:/]([^/:]+/[^/]+)$#\1#')"
work="$(mktemp -d)"
title="$(git log -1 --format=%s)"

# The open pull requests; `make status` prints those that name a task.
gh api "repos/$slug/pulls?state=open&per_page=100" \
  --jq '.[] | "#\(.number)\(if .draft then " (draft)" else "" end)  \(.title)"'

# The files of a pull request.
gh api "repos/$slug/pulls/<n>/files?per_page=100" --jq '.[].filename'

# No conflict with main: `true`. `null` is not computed yet: ask again.
gh api "repos/$slug/pulls/<n>" --jq '.mergeable'

# The number of a branch's open pull request, and its description.
gh api "repos/$slug/pulls?state=open&head=${slug%%/*}:<branch>" --jq '.[0].number'
gh api "repos/$slug/pulls/<n>" --jq '.body' > "$work/description.md"

# A rebase, with nothing uncommitted. The old head is the one last pushed.
git fetch origin <branch> && old="$(git rev-parse FETCH_HEAD)"
# Only when main took a new task's number: before the rebase, once a task, the
# lowest first. It amends, and prints the pair for PR_CHECK_RENUMBERED and the
# row to keep. Rename the pull request's title and description by hand.
scripts/rename-task.sh CRL-T012
git fetch origin main && git rebase origin/main
# At a conflict: hold what both sides mean, `git add` what you made, then
#   git add -u && GIT_EDITOR=true git rebase --continue

# Before the push of a rebase. Leave PR_CHECK_RENUMBERED out with no task
# renumbered; a blank stands between two pairs. The description holds an old
# number only in such a pair.
PR_CHECK_REBASED_FROM="$old" PR_CHECK_RENUMBERED="CRL-T012=CRL-T013" \
  PR_CHECK_DESCRIPTION="$work/description.md" make pr-check

# Push a new branch; push the amended commit.
git push -u origin <branch>
git push --force-with-lease origin <branch>

# Open a draft.
gh api "repos/$slug/pulls" -f title="$title" -f head=<branch> -f base=main \
  -F draft=true -F body=@"$work/description.md" --jq '.number'

# Edit the title and the description.
gh api -X PATCH "repos/$slug/pulls/<n>" -f title="$title" \
  -F body=@"$work/description.md" --jq '.html_url'

# Mark ready: the first in a cloud session, the second elsewhere.
gh api -X POST "repos/$slug/pulls/<n>/ccr/ready_for_review"
gh pr ready <n>

# Close a draft that lost its claim.
gh api -X PATCH "repos/$slug/pulls/<n>" -f state=closed --jq '.state'

# The check runs of the head: status, conclusion, name.
gh api "repos/$slug/commits/$(git rev-parse HEAD)/check-runs?per_page=100" \
  --jq '.check_runs[] | "\(.status) \(.conclusion // "-") \(.name)"'

# Wait for CI on the head. 0: green. 1: a check is not. 2: no answer.
scripts/ci-state.sh wait

# CI's verdict report for the pull request's head, and what `verdict_moves`
# lacks or has too much, or what is open. 0: nothing. 1: it is printed. 2: no answer, as until the job has passed.
scripts/ci-state.sh verdicts <n>

# Squash: refused when the branch has moved from the head you checked.
merge_by_squash() {
  git log -1 --format=%b > "$work/message.txt" &&
    gh api -X PUT "repos/$slug/pulls/<n>/merge" -f merge_method=squash \
      -f sha="$(git rev-parse HEAD)" -f commit_title="$title (#<n>)" \
      -F commit_message=@"$work/message.txt" --jq '.sha'
}
# No release under way, read last since one can start during the waits. It
# prints what holds the merge. A pull request free of the rule (SKILL.md,
# "Merge") leaves `no_release` out.
no_release() {
  # The pull requests before main: one merged in between is then done on main.
  local file task pulls tags last="" last_task=""
  pulls="$(gh api "repos/$slug/pulls?state=open&per_page=100" --jq '.[].title')" &&
    git fetch --quiet origin main && tags="$(git ls-remote --tags origin)" || return 2
  for file in $(git ls-tree --name-only origin/main milestones/ | sort -V); do
    task="$(git show "origin/main:$file" | awk '$1 == "release" { print $2 }')"
    if git show origin/main:TODO.md | grep -qF -e "- [ ] **$task**"; then
      ! grep -wF -e "$task" <<<"$pulls" || return 1
    else
      last="$(basename "$file" .txt)" last_task="$task"
    fi
  done
  [ -z "$last" ] || grep -q "refs/tags/v$last\$" <<<"$tags" ||
    { echo "$last_task is done and v$last has no tag"; return 1; }
}
# At the head to merge. `make pr-check` reads what GitHub has, or fails. "Error
# 3": it names what it could not check. Check that by hand; go on from `wait`.
# `merge-check.sh` exits 2 when main moved while it ran: run it again.
PR_CHECK_NUMBER=<n> make pr-check && scripts/ci-state.sh wait &&
  scripts/ci-state.sh verdicts <n> && scripts/merge-check.sh &&
  scripts/ci-state.sh main && no_release && merge_by_squash

# Main's checks of the merge commit, which the merge printed. Exit 2 and
# "read <commit>": a newer run replaced it; wait again, on that commit.
git fetch origin main && scripts/ci-state.sh wait <sha>

# Take over a branch.
branch="$(gh api "repos/$slug/pulls/<n>" --jq '.head.ref')"
git fetch origin "$branch" && git checkout -B "$branch" FETCH_HEAD
```

- "Fuzz all targets" is the fuzz job. "x509-limbo" and "NIST PKITS" run
  only for the paths `limbo.yml` and `pkits.yml` in `.github/workflows/` list.
- A check that has not started is not green.
